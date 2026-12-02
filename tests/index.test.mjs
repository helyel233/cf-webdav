import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";

function createMockKV() {
  const store = new Map();
  return {
    store,
    async get(key, type) {
      const val = store.get(key);
      if (val === undefined) return null;
      return type === "json" ? JSON.parse(val) : val;
    },
    async put(key, value) { store.set(key, String(value)); },
    async delete(key) { store.delete(key); },
    async list({ prefix = "" } = {}) {
      return {
        keys: [...store.keys()].filter((k) => k.startsWith(prefix)).sort().map((name) => ({ name })),
        list_complete: true,
        cursor: undefined,
      };
    },
  };
}

function createMockBucket() {
  const objects = new Map();
  return {
    objects,
    async head(key) {
      const obj = objects.get(key);
      return obj ? { key, size: obj.body.length, httpEtag: obj.etag, uploaded: obj.uploaded, httpMetadata: obj.httpMetadata, customMetadata: obj.customMetadata } : null;
    },
    async get(key) {
      const obj = objects.get(key);
      if (!obj) return null;
      return {
        key, size: obj.body.length, httpEtag: obj.etag, uploaded: obj.uploaded,
        httpMetadata: obj.httpMetadata, customMetadata: obj.customMetadata, body: obj.body,
        writeHttpMetadata(h) { if (obj.httpMetadata?.contentType) h.set("Content-Type", obj.httpMetadata.contentType); },
        async text() { return new TextDecoder().decode(obj.body); },
      };
    },
    async put(key, value, opts = {}) {
      let bytes;
      if (typeof value === "string") bytes = new TextEncoder().encode(value);
      else if (value instanceof Uint8Array) bytes = value;
      else if (value && typeof value.getReader === "function") {
        const chunks = [];
        const reader = value.getReader();
        while (true) {
          const { done, value: chunk } = await reader.read();
          if (done) break;
          chunks.push(chunk);
        }
        bytes = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
        let offset = 0;
        for (const c of chunks) { bytes.set(c, offset); offset += c.length; }
      } else bytes = new Uint8Array(0);
      const entry = { body: bytes, etag: `"etag-${key}"`, uploaded: new Date(), httpMetadata: opts.httpMetadata || {}, customMetadata: opts.customMetadata || {} };
      objects.set(key, entry);
      return { key, size: bytes.length, httpEtag: entry.etag };
    },
    async delete(keys) { for (const k of Array.isArray(keys) ? keys : [keys]) objects.delete(k); },
    async list({ prefix = "", delimiter } = {}) {
      const matched = [], prefixes = new Set();
      for (const [k, v] of objects.entries()) {
        if (!k.startsWith(prefix)) continue;
        const rest = k.slice(prefix.length);
        if (delimiter && rest.includes(delimiter)) prefixes.add(prefix + rest.slice(0, rest.indexOf(delimiter) + 1));
        else matched.push({ key: k, size: v.body.length, httpEtag: v.etag, uploaded: v.uploaded, customMetadata: v.customMetadata });
      }
      return { objects: matched, delimitedPrefixes: [...prefixes], truncated: false };
    },
  };
}

function createEnv(overrides = {}) {
  return {
    WEBDAV_KV: createMockKV(),
    WEBDAV_BUCKET: createMockBucket(),
    RATE_LIMITER: { async limit() { return { success: true }; } },
    ...overrides,
  };
}

test("default admin bootstrap forces password change and preserves role across session refresh", async () => {
  const env = createEnv();
  const loginRes = await worker.fetch(new Request("https://example.com/__admin/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": "1.2.3.4" },
    body: new URLSearchParams({ username: "admin", password: "admin123456" }).toString(),
  }), env, {});

  assert.equal(loginRes.status, 303);
  assert.equal(loginRes.headers.get("Location"), "/?view=change-password");
  const cookie = loginRes.headers.get("Set-Cookie").split(";")[0];
  const token = cookie.split("=")[1];

  const sessKey = `session:${token}`;
  const sess = await env.WEBDAV_KV.get(sessKey, "json");
  assert.equal(sess.role, "admin");
  await env.WEBDAV_KV.put(sessKey, JSON.stringify({ ...sess, lastSeen: Date.now() - 120_000 }));

  const checkRes = await worker.fetch(new Request("https://example.com/?view=change-password", {
    headers: { Cookie: cookie, "CF-Connecting-IP": "1.2.3.4" },
  }), env, {});
  assert.equal(checkRes.status, 200);
  assert.equal((await env.WEBDAV_KV.get(sessKey, "json")).role, "admin");
});

test("CSRF: GET logout does not revoke session, cross-origin POST returns 403", async () => {
  const env = createEnv();
  await env.WEBDAV_KV.put("session:tok1", JSON.stringify({ user: "admin", lastSeen: Date.now(), exp: Date.now() + 3600_000, role: "admin" }));

  await worker.fetch(new Request("https://example.com/?action=logout", {
    method: "GET",
    headers: { Cookie: "cf_webdav_session=tok1" },
  }), env, {});
  assert.ok(await env.WEBDAV_KV.get("session:tok1"));

  const crossRes = await worker.fetch(new Request("https://example.com/?action=logout", {
    method: "POST",
    headers: { Cookie: "cf_webdav_session=tok1", Origin: "https://evil.example" },
  }), env, {});
  assert.equal(crossRes.status, 403);
  assert.ok(await env.WEBDAV_KV.get("session:tok1"));

  const okRes = await worker.fetch(new Request("https://example.com/?action=logout", {
    method: "POST",
    headers: { Cookie: "cf_webdav_session=tok1", Origin: "https://example.com" },
  }), env, {});
  assert.equal(okRes.status, 303);
  assert.equal(await env.WEBDAV_KV.get("session:tok1"), null);
});

test("RATE_LIMITER protects share routes", async () => {
  const env = createEnv({
    RATE_LIMITER: { async limit() { return { success: false }; } },
  });
  const res = await worker.fetch(new Request("https://example.com/s/abcdef1234", {
    headers: { "CF-Connecting-IP": "1.2.3.4" },
  }), env, {});
  assert.equal(res.status, 429);
  assert.equal(res.headers.get("Retry-After"), "60");
});

test("folder MOVE removes source directly without copying into __trash/", async () => {
  const env = createEnv();
  const auth = `Basic ${btoa("admin:admin123456")}`;
  const putRes = await worker.fetch(new Request("https://example.com/src-dir/hello.txt", {
    method: "PUT",
    headers: { Authorization: auth, "Content-Length": "5", "CF-Connecting-IP": "1.2.3.4" },
    body: "hello",
  }), env, {});
  assert.equal(putRes.status, 201);

  const moveRes = await worker.fetch(new Request("https://example.com/src-dir", {
    method: "MOVE",
    headers: { Authorization: auth, Destination: "https://example.com/dst-dir", "CF-Connecting-IP": "1.2.3.4" },
  }), env, {});
  assert.equal(moveRes.status, 201);

  const keys = [...env.WEBDAV_BUCKET.objects.keys()];
  assert.ok(keys.some((k) => k.endsWith("/r2/dst-dir/hello.txt")));
  assert.ok(!keys.some((k) => k.endsWith("/r2/src-dir/hello.txt")));
  assert.ok(!keys.some((k) => k.includes("__trash/")));
});

test("per-IP rate limit buckets admin UI and WebDAV separately", async () => {
  const keys = [];
  const env = createEnv({ RATE_LIMITER: { async limit({ key }) { keys.push(key); return { success: true }; } } });
  const auth = `Basic ${btoa("admin:admin123456")}`;

  await worker.fetch(new Request("https://example.com/", {
    headers: { "CF-Connecting-IP": "1.2.3.4" },
  }), env, {});
  // WebDAV 客户端会 PROPFIND 根路径，不能因为 pathname 是 "/" 就算进管理页的桶
  await worker.fetch(new Request("https://example.com/", {
    method: "PROPFIND",
    headers: { Authorization: auth, "CF-Connecting-IP": "1.2.3.4" },
  }), env, {});

  assert.deepEqual(keys, ["ui:1.2.3.4", "dav:1.2.3.4"]);
});

test("WebDAV auth failures are counted, cleared on success, and block while at the limit", async () => {
  const env = createEnv();
  const bad = `Basic ${btoa("admin:wrong-password")}`;
  const good = `Basic ${btoa("admin:admin123456")}`;
  const counterKeys = () => [...env.WEBDAV_KV.store.keys()].filter((k) => k.startsWith("authlimit:dav:"));
  const put = (auth) => worker.fetch(new Request("https://example.com/f.txt", {
    method: "PUT",
    headers: { Authorization: auth, "Content-Length": "1", "CF-Connecting-IP": "1.2.3.4" },
    body: "x",
  }), env, {});

  assert.equal((await put(bad)).status, 401);
  assert.equal(counterKeys().length, 1);

  // 认证成功必须清掉本窗口的失败计数，否则用户改对密码后还要被剩余窗口时间挡在门外
  assert.equal((await put(good)).status, 201);
  assert.equal(counterKeys().length, 0);

  // 计数打满后即使密码正确也拒绝，避免客户端无限重试变成在线爆破
  assert.equal((await put(bad)).status, 401);
  const [limitKey] = counterKeys();
  env.WEBDAV_KV.store.set(limitKey, "9999");
  assert.equal((await put(good)).status, 401);
});

test("admin login success clears the failure counter for the window", async () => {
  const env = createEnv();
  const loginKeys = () => [...env.WEBDAV_KV.store.keys()].filter((k) => k.startsWith("authlimit:login:"));
  const login = (password) => worker.fetch(new Request("https://example.com/__admin/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": "1.2.3.4" },
    body: new URLSearchParams({ username: "admin", password }).toString(),
  }), env, {});

  assert.equal((await login("wrong-password")).status, 200);
  assert.equal(loginKeys().length, 1);

  // 同一窗口内先错后对：登录成功必须清零，否则之后任意一次失误都会立刻整段锁定
  assert.equal((await login("admin123456")).status, 303);
  assert.equal(loginKeys().length, 0);
});

test("PROPFIND depth=1 reuses R2 list metadata instead of head per entry", async () => {
  const env = createEnv();
  const auth = `Basic ${btoa("admin:admin123456")}`;
  for (const name of ["a.txt", "b.txt", "c.txt"]) {
    const res = await worker.fetch(new Request(`https://example.com/dir/${name}`, {
      method: "PUT",
      headers: { Authorization: auth, "Content-Length": "5", "CF-Connecting-IP": "1.2.3.4" },
      body: "hello",
    }), env, {});
    assert.equal(res.status, 201);
  }

  const bucket = env.WEBDAV_BUCKET;
  const originalHead = bucket.head.bind(bucket);
  let heads = 0;
  bucket.head = async (key) => { heads += 1; return originalHead(key); };

  const res = await worker.fetch(new Request("https://example.com/dir", {
    method: "PROPFIND",
    headers: { Authorization: auth, Depth: "1", "CF-Connecting-IP": "1.2.3.4" },
  }), env, {});
  const xml = await res.text();

  assert.equal(res.status, 207);
  // 元数据必须仍然正确：三个文件各自的长度与 ETag 都要出现
  assert.equal(xml.match(/<d:getcontentlength>5<\/d:getcontentlength>/g)?.length, 3);
  assert.equal(xml.match(/<d:getetag>&quot;etag-/g)?.length, 3);
  // 只有根资源自身需要 head 判断是不是目录，子条目一律复用列表元数据
  assert.equal(heads, 1);
});
