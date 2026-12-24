import { test } from "node:test";
import assert from "node:assert/strict";
import { deflateRawSync } from "node:zlib";
import worker from "../src/worker.js";

// --- Mock R2 ---------------------------------------------------------------
async function toBytes(body) {
  if (body == null) return new Uint8Array(0);
  if (body instanceof Uint8Array) return body;
  if (typeof body === "string") return new TextEncoder().encode(body);
  return new Uint8Array(await new Response(body).arrayBuffer());
}

class MockR2 {
  constructor() {
    this.objects = new Map(); // key -> { bytes, httpMetadata, uploaded }
    this.uploads = new Map(); // uploadId -> { key, parts, httpMetadata }
    this.counter = 0;
  }
  async put(key, body, opts = {}) {
    const bytes = await toBytes(body);
    this.objects.set(key, {
      bytes, httpMetadata: opts.httpMetadata || {}, uploaded: new Date(),
    });
    return { key, size: bytes.length };
  }
  async get(key) {
    const obj = this.objects.get(key);
    if (!obj) return null;
    return {
      key, size: obj.bytes.length, httpMetadata: obj.httpMetadata,
      uploaded: obj.uploaded,
      body: new Response(obj.bytes).body,
      arrayBuffer: async () => obj.bytes.slice().buffer,
    };
  }
  async head(key) {
    const obj = this.objects.get(key);
    if (!obj) return null;
    return { key, size: obj.bytes.length, httpMetadata: obj.httpMetadata };
  }
  async list({ prefix = "", delimiter, limit = 1000, cursor } = {}) {
    const keys = [...this.objects.keys()].filter((k) => k.startsWith(prefix)).sort();
    const delimited = new Set();
    const objects = [];
    for (const key of keys) {
      const rest = key.slice(prefix.length);
      if (delimiter && rest.includes(delimiter)) {
        delimited.add(prefix + rest.slice(0, rest.indexOf(delimiter) + 1));
      } else {
        const obj = this.objects.get(key);
        objects.push({ key, size: obj.bytes.length, uploaded: obj.uploaded });
      }
    }
    const start = cursor ? Number(cursor) : 0;
    const page = objects.slice(start, start + limit);
    const truncated = start + limit < objects.length;
    return {
      objects: page,
      delimitedPrefixes: [...delimited],
      truncated,
      cursor: truncated ? String(start + limit) : undefined,
    };
  }
  async delete(keys) {
    for (const key of Array.isArray(keys) ? keys : [keys]) this.objects.delete(key);
  }
  async createMultipartUpload(key, opts = {}) {
    const uploadId = `upload-${++this.counter}`;
    this.uploads.set(uploadId, { key, parts: new Map(), httpMetadata: opts.httpMetadata || {} });
    return { uploadId, key };
  }
  resumeMultipartUpload(key, uploadId) {
    const uploads = this.uploads;
    const objects = this.objects;
    return {
      async uploadPart(partNumber, body) {
        const bytes = await toBytes(body);
        const upload = uploads.get(uploadId);
        if (!upload) throw new Error("no such upload");
        upload.parts.set(partNumber, bytes);
        return { partNumber, etag: `etag-${partNumber}-${bytes.length}` };
      },
      async complete(parts) {
        const upload = uploads.get(uploadId);
        if (!upload) throw new Error("no such upload");
        const chunks = parts.map((p) => {
          const bytes = upload.parts.get(p.partNumber);
          if (!bytes) throw new Error("missing part");
          return bytes;
        });
        const total = chunks.reduce((n, c) => n + c.length, 0);
        const merged = new Uint8Array(total);
        let off = 0;
        for (const c of chunks) { merged.set(c, off); off += c.length; }
        objects.set(key, { bytes: merged, httpMetadata: upload.httpMetadata, uploaded: new Date() });
        uploads.delete(uploadId);
        return { key, size: total };
      },
      async abort() { uploads.delete(uploadId); },
    };
  }
}

function makeEnv() {
  return {
    BUCKET: new MockR2(),
    VIEWER_PASSWORD: "viewer-pass-123",
    ADMIN_PASSWORD: "admin-pass-456",
    SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
  };
}

let ipCounter = 0;
async function call(env, path, opts = {}) {
  const headers = { "x-komashare": "1", "cf-connecting-ip": opts.ip || `10.0.0.${++ipCounter}` };
  if (opts.cookie) headers.cookie = opts.cookie;
  Object.assign(headers, opts.headers || {});
  let body = opts.body;
  if (opts.json !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(opts.json);
  }
  const req = new Request(`http://komashare.test${path}`, {
    method: opts.method || "GET", headers, body,
  });
  return worker.fetch(req, env);
}

async function login(env, password) {
  const res = await call(env, "/api/login", { method: "POST", json: { password } });
  assert.equal(res.status, 200);
  const setCookie = res.headers.get("set-cookie");
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  assert.match(setCookie, /SameSite=Lax/);
  const data = await res.json();
  return { cookie: setCookie.split(";")[0], role: data.role };
}

// Independent (bitwise, non-table) CRC-32 to cross-check the worker's ZIPs.
function crc32Independent(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let k = 0; k < 8; k++) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

// Minimal ZIP builder for fixtures (store + deflate, optional lying header).
function buildZip(entries) {
  const chunks = [];
  const central = [];
  let offset = 0;
  for (const entry of entries) {
    const nameBytes = new TextEncoder().encode(entry.name);
    const method = entry.method || 0;
    const compressed = method === 8 ? deflateRawSync(entry.data) : entry.data;
    const crc = crc32Independent(entry.data);
    const claimed = entry.claimedUncompressed ?? entry.data.length;
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true);
    local.setUint16(6, 0x0800, true);
    local.setUint16(8, method, true);
    local.setUint32(14, crc, true);
    local.setUint32(18, compressed.length, true);
    local.setUint32(22, claimed, true);
    local.setUint16(26, nameBytes.length, true);
    chunks.push(new Uint8Array(local.buffer), nameBytes, compressed);

    const cd = new DataView(new ArrayBuffer(46));
    cd.setUint32(0, 0x02014b50, true);
    cd.setUint16(6, 20, true);
    cd.setUint16(8, 0x0800, true);
    cd.setUint16(10, method, true);
    cd.setUint32(16, crc, true);
    cd.setUint32(20, compressed.length, true);
    cd.setUint32(24, claimed, true);
    cd.setUint16(28, nameBytes.length, true);
    cd.setUint32(42, offset, true);
    central.push(new Uint8Array(cd.buffer), nameBytes);
    offset += 30 + nameBytes.length + compressed.length;
  }
  const cdStart = offset;
  const cdSize = central.reduce((n, c) => n + c.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, entries.length, true);
  end.setUint16(10, entries.length, true);
  end.setUint32(12, cdSize, true);
  end.setUint32(16, cdStart, true);
  const all = [...chunks, ...central, new Uint8Array(end.buffer)];
  const total = all.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of all) { out.set(c, pos); pos += c.length; }
  return out;
}

// --- Tests -----------------------------------------------------------------

test("viewer and admin login issue role sessions", async () => {
  const env = makeEnv();
  const viewer = await login(env, "viewer-pass-123");
  assert.equal(viewer.role, "viewer");
  const admin = await login(env, "admin-pass-456");
  assert.equal(admin.role, "admin");
  const me = await call(env, "/api/me", { cookie: admin.cookie });
  assert.deepEqual(await me.json(), { role: "admin" });
});

test("wrong password is rejected", async () => {
  const env = makeEnv();
  const res = await call(env, "/api/login", { method: "POST", json: { password: "nope" } });
  assert.equal(res.status, 401);
});

test("unauthenticated list and download are rejected", async () => {
  const env = makeEnv();
  await env.BUCKET.put("a.txt", "hello");
  assert.equal((await call(env, "/api/list")).status, 401);
  assert.equal((await call(env, "/api/download?key=a.txt")).status, 401);
});

test("viewer cannot upload, delete, or start multipart via direct API calls", async () => {
  const env = makeEnv();
  await env.BUCKET.put("keep.txt", "keep");
  const { cookie } = await login(env, "viewer-pass-123");
  const up = await call(env, "/api/upload?key=evil.txt", {
    method: "POST", cookie, body: new TextEncoder().encode("x"),
  });
  assert.equal(up.status, 403);
  const del = await call(env, "/api/delete", {
    method: "POST", cookie, json: { keys: ["keep.txt"] },
  });
  assert.equal(del.status, 403);
  const mp = await call(env, "/api/upload/start", {
    method: "POST", cookie, json: { key: "evil.bin" },
  });
  assert.equal(mp.status, 403);
  assert.ok(env.BUCKET.objects.has("keep.txt"));
  assert.ok(!env.BUCKET.objects.has("evil.txt"));
});

test("tampered or forged session cookies are rejected", async () => {
  const env = makeEnv();
  const { cookie } = await login(env, "viewer-pass-123");
  const token = cookie.split("=")[1];
  const [payload, sig] = token.split(".");
  // Flip a signature character.
  const badSig = (sig[0] === "A" ? "B" : "A") + sig.slice(1);
  const res1 = await call(env, "/api/me", { cookie: `ks_session=${payload}.${badSig}` });
  assert.equal(res1.status, 401);
  // Forge an admin payload, keep the viewer signature.
  const forgedPayload = Buffer.from(JSON.stringify({
    role: "admin", iat: 0, exp: 9999999999,
  })).toString("base64url");
  const res2 = await call(env, "/api/me", { cookie: `ks_session=${forgedPayload}.${sig}` });
  assert.equal(res2.status, 401);
});

test("path traversal keys are rejected everywhere", async () => {
  const env = makeEnv();
  const { cookie } = await login(env, "admin-pass-456");
  const badKeys = ["../secret.txt", "a/../../b.txt", "/abs.txt", "a\\b.txt", "a//b.txt", "./x.txt"];
  for (const key of badKeys) {
    const dl = await call(env, `/api/download?key=${encodeURIComponent(key)}`, { cookie });
    assert.equal(dl.status, 400, `download ${key}`);
    const up = await call(env, `/api/upload?key=${encodeURIComponent(key)}`, {
      method: "POST", cookie, body: new Uint8Array([1]),
    });
    assert.equal(up.status, 400, `upload ${key}`);
    const del = await call(env, "/api/delete", {
      method: "POST", cookie, json: { keys: [key] },
    });
    assert.equal(del.status, 400, `delete ${key}`);
  }
  const list = await call(env, `/api/list?prefix=${encodeURIComponent("../")}`, { cookie });
  assert.equal(list.status, 400);
});

test("list shows folders and files; download returns content", async () => {
  const env = makeEnv();
  await env.BUCKET.put("lessons/week1.pdf", "pdf-bytes");
  await env.BUCKET.put("lessons/week2.pdf", "pdf2");
  await env.BUCKET.put("readme.txt", "hello students");
  const { cookie } = await login(env, "viewer-pass-123");

  const root = await (await call(env, "/api/list", { cookie })).json();
  assert.deepEqual(root.folders.map((f) => f.key), ["lessons/"]);
  assert.deepEqual(root.files.map((f) => f.name), ["readme.txt"]);

  const sub = await (await call(env, "/api/list?prefix=lessons/", { cookie })).json();
  assert.deepEqual(sub.files.map((f) => f.name), ["week1.pdf", "week2.pdf"]);

  const dl = await call(env, "/api/download?key=readme.txt", { cookie });
  assert.equal(dl.status, 200);
  assert.equal(await dl.text(), "hello students");
  assert.match(dl.headers.get("content-disposition"), /attachment/);
});

test("admin upload, folder create, and delete (incl. folder) work", async () => {
  const env = makeEnv();
  const { cookie } = await login(env, "admin-pass-456");
  const up = await call(env, "/api/upload?key=notes/day1.txt", {
    method: "POST", cookie, body: new TextEncoder().encode("notes"),
  });
  assert.equal(up.status, 200);
  const folder = await call(env, "/api/folder", {
    method: "POST", cookie, json: { prefix: "empty-folder" },
  });
  assert.equal(folder.status, 200);
  const list = await (await call(env, "/api/list", { cookie })).json();
  assert.deepEqual(list.folders.map((f) => f.key).sort(), ["empty-folder/", "notes/"]);
  const del = await call(env, "/api/delete", {
    method: "POST", cookie, json: { keys: ["notes/"] },
  });
  assert.equal(del.status, 200);
  assert.ok(!env.BUCKET.objects.has("notes/day1.txt"));
});

test("oversized single upload is refused with 413", async () => {
  const env = makeEnv();
  const { cookie } = await login(env, "admin-pass-456");
  const res = await call(env, "/api/upload?key=big.bin", {
    method: "POST", cookie, body: new Uint8Array([1]),
    headers: { "content-length": String(200 * 1024 * 1024) },
  });
  assert.equal(res.status, 413);
});

test("multipart upload flow assembles parts in order", async () => {
  const env = makeEnv();
  const { cookie } = await login(env, "admin-pass-456");
  const start = await (await call(env, "/api/upload/start", {
    method: "POST", cookie, json: { key: "video/lesson.mp4" },
  })).json();
  const part1 = await (await call(env,
    `/api/upload/part?key=video/lesson.mp4&uploadId=${start.uploadId}&partNumber=1`,
    { method: "POST", cookie, body: new TextEncoder().encode("hello ") })).json();
  const part2 = await (await call(env,
    `/api/upload/part?key=video/lesson.mp4&uploadId=${start.uploadId}&partNumber=2`,
    { method: "POST", cookie, body: new TextEncoder().encode("world") })).json();
  const complete = await call(env, "/api/upload/complete", {
    method: "POST", cookie,
    json: { key: "video/lesson.mp4", uploadId: start.uploadId, parts: [part2, part1] },
  });
  assert.equal(complete.status, 200);
  const dl = await call(env, "/api/download?key=video/lesson.mp4", { cookie });
  assert.equal(await dl.text(), "hello world");
});

test("batch download produces a valid store-format ZIP with correct CRCs", async () => {
  const env = makeEnv();
  const a = new TextEncoder().encode("alpha content ".repeat(50));
  const b = new Uint8Array([0, 1, 2, 3, 255, 254, 253]);
  await env.BUCKET.put("docs/a.txt", a);
  await env.BUCKET.put("docs/b.bin", b);
  const { cookie } = await login(env, "viewer-pass-123");
  const res = await call(env, "/api/batch-download", {
    method: "POST", cookie, json: { keys: ["docs/a.txt", "docs/b.bin"] },
  });
  assert.equal(res.status, 200);
  const zip = new Uint8Array(await res.arrayBuffer());
  const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  // EOCD is the last 22 bytes.
  const eocd = zip.length - 22;
  assert.equal(view.getUint32(eocd, true), 0x06054b50);
  assert.equal(view.getUint16(eocd + 10, true), 2);
  const cdOffset = view.getUint32(eocd + 16, true);
  const expected = new Map([["docs/a.txt", a], ["docs/b.bin", b]]);
  let pos = cdOffset;
  for (let i = 0; i < 2; i++) {
    assert.equal(view.getUint32(pos, true), 0x02014b50);
    const crc = view.getUint32(pos + 16, true);
    const size = view.getUint32(pos + 24, true);
    const nameLen = view.getUint16(pos + 28, true);
    const localOffset = view.getUint32(pos + 42, true);
    const name = new TextDecoder().decode(zip.subarray(pos + 46, pos + 46 + nameLen));
    const original = expected.get(name);
    assert.ok(original, `unexpected entry ${name}`);
    assert.equal(size, original.length);
    assert.equal(crc, crc32Independent(original));
    // Data sits after the local header; verify the bytes round-trip.
    const localNameLen = view.getUint16(localOffset + 26, true);
    const dataStart = localOffset + 30 + localNameLen;
    assert.deepEqual(zip.subarray(dataStart, dataStart + size), original);
    pos += 46 + nameLen;
  }
});

test("batch download enforces the file-count cap", async () => {
  const env = makeEnv();
  const { cookie } = await login(env, "viewer-pass-123");
  const keys = Array.from({ length: 501 }, (_, i) => `f${i}.txt`);
  const res = await call(env, "/api/batch-download", {
    method: "POST", cookie, json: { keys },
  });
  assert.equal(res.status, 400);
});

test("zip preview lists entries and extracts store + deflate entries", async () => {
  const env = makeEnv();
  const stored = new TextEncoder().encode("stored entry text");
  const deflated = new TextEncoder().encode("deflate me ".repeat(200));
  const zip = buildZip([
    { name: "inner/stored.txt", data: stored, method: 0 },
    { name: "inner/deflated.txt", data: deflated, method: 8 },
  ]);
  await env.BUCKET.put("bundle.zip", zip);
  const { cookie } = await login(env, "viewer-pass-123");

  const list = await (await call(env, "/api/zip/list?key=bundle.zip", { cookie })).json();
  assert.deepEqual(list.entries.map((e) => e.name),
    ["inner/stored.txt", "inner/deflated.txt"]);
  assert.ok(list.entries.every((e) => e.supported));

  const dl1 = await call(env,
    "/api/zip/download?key=bundle.zip&entry=inner/stored.txt", { cookie });
  assert.equal(await dl1.text(), "stored entry text");
  const dl2 = await call(env,
    "/api/zip/download?key=bundle.zip&entry=inner/deflated.txt", { cookie });
  assert.deepEqual(new Uint8Array(await dl2.arrayBuffer()), deflated);
});

test("zip bomb guards refuse absurd expansion", async () => {
  const env = makeEnv();
  const small = new Uint8Array(1000); // zeros, deflates tiny
  const zip = buildZip([
    { name: "bomb.bin", data: small, method: 8, claimedUncompressed: 50 * 1024 * 1024 },
  ]);
  await env.BUCKET.put("bomb.zip", zip);
  const { cookie } = await login(env, "viewer-pass-123");
  const res = await call(env, "/api/zip/download?key=bomb.zip&entry=bomb.bin", { cookie });
  assert.equal(res.status, 400);
});

test("login rate limit blocks after repeated failures", async () => {
  const env = makeEnv();
  const ip = "192.0.2.99";
  for (let i = 0; i < 10; i++) {
    const res = await call(env, "/api/login", {
      method: "POST", ip, json: { password: "wrong" },
    });
    assert.equal(res.status, 401);
  }
  // Even the correct password is now refused from this IP.
  const blocked = await call(env, "/api/login", {
    method: "POST", ip, json: { password: "admin-pass-456" },
  });
  assert.equal(blocked.status, 429);
  // A different IP is unaffected.
  const other = await call(env, "/api/login", {
    method: "POST", ip: "192.0.2.100", json: { password: "admin-pass-456" },
  });
  assert.equal(other.status, 200);
});

test("state-changing requests without the CSRF header are refused", async () => {
  const env = makeEnv();
  const { cookie } = await login(env, "admin-pass-456");
  const req = new Request("http://komashare.test/api/delete", {
    method: "POST",
    headers: { cookie, "content-type": "application/json" },
    body: JSON.stringify({ keys: ["x.txt"] }),
  });
  const res = await worker.fetch(req, env);
  assert.equal(res.status, 403);
});

test("index page carries security headers; missing config fails closed", async () => {
  const env = makeEnv();
  const res = await call(env, "/");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.match(await res.text(), /KomaShare/);

  const broken = { BUCKET: new MockR2() }; // no secrets set
  const res2 = await call(broken, "/api/list");
  assert.equal(res2.status, 500);
});
