// KomaShare — password-protected file sharing for teachers & small tutoring
// businesses, on Cloudflare Workers + R2. Zero runtime dependencies.
// MIT License. See README.md for setup and security notes.

const SESSION_COOKIE = "ks_session";
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const MAX_KEY_LENGTH = 512;
const MAX_SINGLE_UPLOAD_BYTES = 100 * 1024 * 1024; // larger files use multipart
const MAX_PART_BYTES = 64 * 1024 * 1024;
const MAX_BATCH_FILES = 500;
const MAX_BATCH_BYTES = 512 * 1024 * 1024;
const MAX_DELETE_KEYS = 1000;
const MAX_ZIP_PREVIEW_BYTES = 64 * 1024 * 1024; // whole archive buffered for parsing
const MAX_ZIP_ENTRIES = 2000;
const MAX_ZIP_ENTRY_BYTES = 128 * 1024 * 1024; // uncompressed, per entry extracted
const MAX_ZIP_TOTAL_UNCOMPRESSED = 512 * 1024 * 1024;
const MAX_ZIP_RATIO = 100; // uncompressed : compressed, zip-bomb guard
const LOGIN_MAX_FAILURES = 10;
const LOGIN_WINDOW_MS = 10 * 60 * 1000;
const LOGIN_BLOCK_MS = 15 * 60 * 1000;

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...securityHeaders(),
      ...extraHeaders,
    },
  });
}

function errorJson(message, status) {
  return json({ error: message }, status);
}

function securityHeaders() {
  return {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "content-security-policy":
      "default-src 'self'; script-src 'self' 'unsafe-inline'; " +
      "style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
      "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  };
}

function base64UrlEncode(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// Constant-time comparison for equal-length byte arrays.
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// Compare passwords without leaking length or prefix via timing:
// hash both sides first, then compare the fixed-length digests.
async function passwordMatches(candidate, expected) {
  if (typeof candidate !== "string" || typeof expected !== "string" || expected.length === 0) {
    return false;
  }
  const [a, b] = await Promise.all([
    sha256(encoder.encode(candidate)),
    sha256(encoder.encode(expected)),
  ]);
  return timingSafeEqual(a, b);
}

async function hmacSign(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return new Uint8Array(sig);
}

// ---------------------------------------------------------------------------
// Sessions: HMAC-signed cookie carrying the role. No server-side state.
// ---------------------------------------------------------------------------

async function createSessionCookie(env, role) {
  const now = Math.floor(Date.now() / 1000);
  const payload = base64UrlEncode(encoder.encode(JSON.stringify({
    role, iat: now, exp: now + SESSION_TTL_SECONDS,
  })));
  const sig = base64UrlEncode(await hmacSign(env.SESSION_SECRET, payload));
  return `${SESSION_COOKIE}=${payload}.${sig}; HttpOnly; Secure; SameSite=Lax; ` +
    `Path=/; Max-Age=${SESSION_TTL_SECONDS}`;
}

async function readSession(request, env) {
  const cookieHeader = request.headers.get("cookie") || "";
  let token = null;
  for (const part of cookieHeader.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === SESSION_COOKIE) token = rest.join("=");
  }
  if (!token) return null;
  const dot = token.lastIndexOf(".");
  if (dot <= 0) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  let givenSig;
  try {
    givenSig = base64UrlDecode(sig);
  } catch {
    return null;
  }
  const expectedSig = await hmacSign(env.SESSION_SECRET, payload);
  if (!timingSafeEqual(givenSig, expectedSig)) return null;
  let data;
  try {
    data = JSON.parse(decoder.decode(base64UrlDecode(payload)));
  } catch {
    return null;
  }
  if (data.role !== "viewer" && data.role !== "admin") return null;
  if (typeof data.exp !== "number" || data.exp < Math.floor(Date.now() / 1000)) return null;
  return { role: data.role };
}

// ---------------------------------------------------------------------------
// Login rate limiting (best-effort, per isolate). For hard guarantees add a
// Cloudflare rate-limiting rule — see README "Security notes".
// ---------------------------------------------------------------------------

const loginAttempts = new Map(); // ip -> { failures, windowStart, blockedUntil }

function loginRateLimitState(ip) {
  const now = Date.now();
  let entry = loginAttempts.get(ip);
  if (!entry || now - entry.windowStart > LOGIN_WINDOW_MS) {
    entry = { failures: 0, windowStart: now, blockedUntil: 0 };
    loginAttempts.set(ip, entry);
  }
  return entry;
}

function recordLoginFailure(ip) {
  const entry = loginRateLimitState(ip);
  entry.failures += 1;
  if (entry.failures >= LOGIN_MAX_FAILURES) {
    entry.blockedUntil = Date.now() + LOGIN_BLOCK_MS;
  }
}

function clientIp(request) {
  return request.headers.get("cf-connecting-ip") ||
    (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() ||
    "unknown";
}

// ---------------------------------------------------------------------------
// Key / path validation. R2 keys are flat strings; folders are "/" prefixes.
// Reject anything that could escape the intended prefix or confuse clients.
// ---------------------------------------------------------------------------

export function validateKey(key) {
  if (typeof key !== "string" || key.length === 0 || key.length > MAX_KEY_LENGTH) return false;
  if (key.startsWith("/") || key.includes("\\") || key.includes("\0")) return false;
  for (const ch of key) {
    const code = ch.codePointAt(0);
    if (code < 0x20 || code === 0x7f) return false;
  }
  const segments = key.split("/");
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (seg === "." || seg === "..") return false;
    if (seg === "" && i !== segments.length - 1) return false; // no "//"
  }
  return true;
}

export function validatePrefix(prefix) {
  if (prefix === "") return true;
  if (!prefix.endsWith("/")) return false;
  return validateKey(prefix);
}

function fileNameOf(key) {
  const idx = key.lastIndexOf("/");
  return idx >= 0 ? key.slice(idx + 1) : key;
}

function contentDisposition(filename) {
  const fallback = filename.replace(/[^\x20-\x7e]/g, "_").replace(/"/g, "'");
  return `attachment; filename="${fallback}"; filename*=UTF-8''${encodeURIComponent(filename)}`;
}

// ---------------------------------------------------------------------------
// CRC-32 (ZIP) and a streaming store-format ZIP writer.
// ---------------------------------------------------------------------------

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

export function crc32Update(crc, bytes) {
  let c = crc ^ 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function crc32(bytes) {
  return crc32Update(0, bytes);
}

function dosDateTime(date = new Date()) {
  const year = Math.max(1980, date.getFullYear());
  const dosDate = ((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) |
    Math.floor(date.getSeconds() / 2);
  return { dosDate, dosTime };
}

// entries: [{ name, size, open: () => Promise<ReadableStream> }]
// Streams a store-format (uncompressed) ZIP using data descriptors, so file
// contents are never fully buffered in memory.
export function createZipStream(entries) {
  const central = [];
  let offset = 0;
  let index = 0;
  let reader = null;
  let current = null;

  async function startEntry(controller) {
    const entry = entries[index];
    const nameBytes = encoder.encode(entry.name);
    const { dosDate, dosTime } = dosDateTime();
    const header = new DataView(new ArrayBuffer(30));
    header.setUint32(0, 0x04034b50, true); // local file header
    header.setUint16(4, 20, true); // version needed
    header.setUint16(6, 0x0808, true); // flags: UTF-8 names + data descriptor
    header.setUint16(8, 0, true); // method: store
    header.setUint16(10, dosTime, true);
    header.setUint16(12, dosDate, true);
    header.setUint32(14, 0, true); // crc (in descriptor)
    header.setUint32(18, 0, true); // compressed size (in descriptor)
    header.setUint32(22, 0, true); // uncompressed size (in descriptor)
    header.setUint16(26, nameBytes.length, true);
    header.setUint16(28, 0, true); // extra length
    current = {
      entry, nameBytes, dosDate, dosTime,
      localOffset: offset, crc: 0, size: 0,
    };
    controller.enqueue(new Uint8Array(header.buffer));
    controller.enqueue(nameBytes);
    offset += 30 + nameBytes.length;
    const body = await entry.open();
    reader = body.getReader();
  }

  function finishEntry(controller) {
    const descriptor = new DataView(new ArrayBuffer(16));
    descriptor.setUint32(0, 0x08074b50, true); // data descriptor signature
    descriptor.setUint32(4, current.crc, true);
    descriptor.setUint32(8, current.size, true);
    descriptor.setUint32(12, current.size, true);
    controller.enqueue(new Uint8Array(descriptor.buffer));
    offset += 16;
    central.push(current);
    current = null;
    reader = null;
    index += 1;
  }

  function writeCentralDirectory(controller) {
    const cdStart = offset;
    for (const item of central) {
      const header = new DataView(new ArrayBuffer(46));
      header.setUint32(0, 0x02014b50, true); // central directory entry
      header.setUint16(4, 20, true); // version made by
      header.setUint16(6, 20, true); // version needed
      header.setUint16(8, 0x0808, true);
      header.setUint16(10, 0, true);
      header.setUint16(12, item.dosTime, true);
      header.setUint16(14, item.dosDate, true);
      header.setUint32(16, item.crc, true);
      header.setUint32(20, item.size, true);
      header.setUint32(24, item.size, true);
      header.setUint16(28, item.nameBytes.length, true);
      header.setUint32(42, item.localOffset, true);
      controller.enqueue(new Uint8Array(header.buffer));
      controller.enqueue(item.nameBytes);
      offset += 46 + item.nameBytes.length;
    }
    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true); // end of central directory
    end.setUint16(8, central.length, true);
    end.setUint16(10, central.length, true);
    end.setUint32(12, offset - cdStart, true);
    end.setUint32(16, cdStart, true);
    controller.enqueue(new Uint8Array(end.buffer));
  }

  return new ReadableStream({
    async pull(controller) {
      try {
        if (index >= entries.length) {
          writeCentralDirectory(controller);
          controller.close();
          return;
        }
        if (!current) await startEntry(controller);
        const { done, value } = await reader.read();
        if (done) {
          finishEntry(controller);
          return;
        }
        current.crc = crc32Update(current.crc, value);
        current.size += value.length;
        offset += value.length;
        controller.enqueue(value);
      } catch (err) {
        controller.error(err);
      }
    },
  });
}

// ---------------------------------------------------------------------------
// ZIP reading (preview + single-entry extraction), with bomb guards.
// ---------------------------------------------------------------------------

export function parseZipCentralDirectory(bytes) {
  if (bytes.length < 22) throw new Error("not a zip file");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // Find End Of Central Directory record (scan the trailing comment window).
  let eocd = -1;
  const scanStart = Math.max(0, bytes.length - 22 - 65536);
  for (let i = bytes.length - 22; i >= scanStart; i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("not a zip file");
  const totalEntries = view.getUint16(eocd + 10, true);
  const cdSize = view.getUint32(eocd + 12, true);
  const cdOffset = view.getUint32(eocd + 16, true);
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error("zip64 archives are not supported for preview");
  }
  if (totalEntries > MAX_ZIP_ENTRIES) throw new Error("too many entries in archive");
  if (cdOffset + cdSize > bytes.length) throw new Error("corrupt archive");

  const entries = [];
  let pos = cdOffset;
  let totalUncompressed = 0;
  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > bytes.length || view.getUint32(pos, true) !== 0x02014b50) {
      throw new Error("corrupt archive");
    }
    const flags = view.getUint16(pos + 8, true);
    const method = view.getUint16(pos + 10, true);
    const compressedSize = view.getUint32(pos + 20, true);
    const uncompressedSize = view.getUint32(pos + 24, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const localOffset = view.getUint32(pos + 42, true);
    const nameBytes = bytes.subarray(pos + 46, pos + 46 + nameLen);
    let name;
    if (flags & 0x0800) {
      name = decoder.decode(nameBytes);
    } else {
      // Legacy archives from Chinese Windows tools often use GBK names.
      try { name = new TextDecoder("gbk").decode(nameBytes); }
      catch { name = decoder.decode(nameBytes); }
    }
    totalUncompressed += uncompressedSize;
    entries.push({
      name, method, flags, compressedSize, uncompressedSize, localOffset,
      encrypted: (flags & 0x0001) !== 0,
    });
    pos += 46 + nameLen + extraLen + commentLen;
  }
  if (totalUncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED) {
    throw new Error("archive expands too large");
  }
  return entries;
}

function zipEntryDataRange(bytes, entry) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const pos = entry.localOffset;
  if (pos + 30 > bytes.length || view.getUint32(pos, true) !== 0x04034b50) {
    throw new Error("corrupt archive");
  }
  const nameLen = view.getUint16(pos + 26, true);
  const extraLen = view.getUint16(pos + 28, true);
  const start = pos + 30 + nameLen + extraLen;
  const end = start + entry.compressedSize;
  if (end > bytes.length) throw new Error("corrupt archive");
  return bytes.subarray(start, end);
}

// ---------------------------------------------------------------------------
// API handlers. Every handler receives the verified session; role checks are
// enforced here on the server, never trusted from the client.
// ---------------------------------------------------------------------------

async function handleLogin(request, env) {
  const ip = clientIp(request);
  const state = loginRateLimitState(ip);
  if (state.blockedUntil > Date.now()) {
    return errorJson("too many failed attempts, try again later", 429);
  }
  let body;
  try { body = await request.json(); } catch { return errorJson("invalid request", 400); }
  const password = body && body.password;
  // Check admin first so that if both passwords were (unwisely) set to the
  // same value, the stronger role wins instead of locking the owner out.
  let role = null;
  if (await passwordMatches(password, env.ADMIN_PASSWORD)) role = "admin";
  else if (await passwordMatches(password, env.VIEWER_PASSWORD)) role = "viewer";
  if (!role) {
    recordLoginFailure(ip);
    return errorJson("incorrect password", 401);
  }
  loginAttempts.delete(ip);
  return json({ role }, 200, { "set-cookie": await createSessionCookie(env, role) });
}

async function handleList(request, env) {
  const url = new URL(request.url);
  let prefix = url.searchParams.get("prefix") || "";
  if (prefix && !prefix.endsWith("/")) prefix += "/";
  if (!validatePrefix(prefix)) return errorJson("invalid prefix", 400);
  const cursor = url.searchParams.get("cursor") || undefined;
  const result = await env.BUCKET.list({
    prefix, delimiter: "/", limit: 1000, cursor,
  });
  const folders = (result.delimitedPrefixes || []).map((p) => ({
    key: p, name: fileNameOf(p.slice(0, -1)),
  }));
  const files = result.objects
    .filter((obj) => obj.key !== prefix && !obj.key.endsWith("/.komashare-folder"))
    .map((obj) => ({
      key: obj.key,
      name: fileNameOf(obj.key),
      size: obj.size,
      uploaded: obj.uploaded ? new Date(obj.uploaded).toISOString() : null,
    }));
  return json({
    prefix, folders, files,
    truncated: Boolean(result.truncated),
    cursor: result.truncated ? result.cursor : null,
  });
}

async function handleDownload(request, env) {
  const url = new URL(request.url);
  const key = url.searchParams.get("key") || "";
  if (!validateKey(key) || key.endsWith("/")) return errorJson("invalid key", 400);
  const obj = await env.BUCKET.get(key);
  if (!obj) return errorJson("file not found", 404);
  const headers = new Headers(securityHeaders());
  headers.set("content-type",
    (obj.httpMetadata && obj.httpMetadata.contentType) || "application/octet-stream");
  headers.set("content-disposition", contentDisposition(fileNameOf(key)));
  headers.set("cache-control", "private, no-store");
  if (typeof obj.size === "number") headers.set("content-length", String(obj.size));
  return new Response(obj.body, { headers });
}

async function handleBatchDownload(request, env) {
  let body;
  try { body = await request.json(); } catch { return errorJson("invalid request", 400); }
  const keys = body && body.keys;
  if (!Array.isArray(keys) || keys.length === 0) return errorJson("no files selected", 400);
  if (keys.length > MAX_BATCH_FILES) {
    return errorJson(`too many files (max ${MAX_BATCH_FILES})`, 400);
  }
  const uniqueKeys = [...new Set(keys)];
  for (const key of uniqueKeys) {
    if (!validateKey(key) || key.endsWith("/")) return errorJson("invalid key", 400);
  }
  // Resolve sizes up front so caps are enforced before streaming starts.
  const entries = [];
  let total = 0;
  const usedNames = new Map();
  for (const key of uniqueKeys) {
    const head = await env.BUCKET.head(key);
    if (!head) return errorJson(`file not found: ${fileNameOf(key)}`, 404);
    total += head.size || 0;
    if (total > MAX_BATCH_BYTES) {
      return errorJson("selection too large for one ZIP, download in smaller batches", 413);
    }
    // Keep the folder structure inside the ZIP; de-duplicate exact repeats.
    let name = key;
    const seen = usedNames.get(name) || 0;
    usedNames.set(name, seen + 1);
    if (seen > 0) {
      const dot = name.lastIndexOf(".");
      name = dot > name.lastIndexOf("/")
        ? `${name.slice(0, dot)} (${seen})${name.slice(dot)}`
        : `${name} (${seen})`;
    }
    entries.push({
      name,
      size: head.size || 0,
      open: async () => {
        const obj = await env.BUCKET.get(key);
        if (!obj) throw new Error("file disappeared during download");
        return obj.body;
      },
    });
  }
  const headers = new Headers(securityHeaders());
  headers.set("content-type", "application/zip");
  headers.set("content-disposition", contentDisposition("komashare-download.zip"));
  headers.set("cache-control", "private, no-store");
  return new Response(createZipStream(entries), { headers });
}

async function loadZipArchive(env, key) {
  if (!validateKey(key) || !/\.zip$/i.test(key)) {
    return { error: errorJson("not a zip file", 400) };
  }
  const head = await env.BUCKET.head(key);
  if (!head) return { error: errorJson("file not found", 404) };
  if (head.size > MAX_ZIP_PREVIEW_BYTES) {
    return { error: errorJson("archive too large to preview, download it instead", 413) };
  }
  const obj = await env.BUCKET.get(key);
  if (!obj) return { error: errorJson("file not found", 404) };
  const bytes = new Uint8Array(await obj.arrayBuffer());
  let entries;
  try {
    entries = parseZipCentralDirectory(bytes);
  } catch (err) {
    return { error: errorJson(err.message, 400) };
  }
  return { bytes, entries };
}

async function handleZipList(request, env) {
  const key = new URL(request.url).searchParams.get("key") || "";
  const { entries, error } = await loadZipArchive(env, key);
  if (error) return error;
  return json({
    entries: entries
      .filter((e) => !e.name.endsWith("/"))
      .map((e) => ({
        name: e.name,
        size: e.uncompressedSize,
        compressedSize: e.compressedSize,
        supported: !e.encrypted && (e.method === 0 || e.method === 8),
      })),
  });
}

async function handleZipEntryDownload(request, env) {
  const url = new URL(request.url);
  const key = url.searchParams.get("key") || "";
  const entryName = url.searchParams.get("entry") || "";
  const { bytes, entries, error } = await loadZipArchive(env, key);
  if (error) return error;
  const entry = entries.find((e) => e.name === entryName && !e.name.endsWith("/"));
  if (!entry) return errorJson("entry not found in archive", 404);
  if (entry.encrypted) return errorJson("encrypted entries are not supported", 400);
  if (entry.uncompressedSize > MAX_ZIP_ENTRY_BYTES) {
    return errorJson("entry too large to extract here, download the archive instead", 413);
  }
  if (entry.compressedSize > 0 &&
      entry.uncompressedSize / entry.compressedSize > MAX_ZIP_RATIO) {
    return errorJson("entry looks like a zip bomb, refusing to extract", 400);
  }
  let data;
  try {
    data = zipEntryDataRange(bytes, entry);
  } catch (err) {
    return errorJson(err.message, 400);
  }
  let body;
  if (entry.method === 0) {
    body = data;
  } else if (entry.method === 8) {
    body = new Response(data).body.pipeThrough(new DecompressionStream("deflate-raw"));
  } else {
    return errorJson("unsupported compression method in archive", 400);
  }
  const headers = new Headers(securityHeaders());
  headers.set("content-type", "application/octet-stream");
  headers.set("content-disposition", contentDisposition(fileNameOf(entry.name)));
  headers.set("cache-control", "private, no-store");
  return new Response(body, { headers });
}

// --- Admin-only handlers below. The router rejects non-admin sessions first.

async function handleUpload(request, env) {
  const url = new URL(request.url);
  const key = url.searchParams.get("key") || "";
  if (!validateKey(key) || key.endsWith("/")) return errorJson("invalid key", 400);
  const length = Number(request.headers.get("content-length") || 0);
  if (length > MAX_SINGLE_UPLOAD_BYTES) {
    return errorJson("file too large for single upload, use chunked upload", 413);
  }
  if (!request.body) return errorJson("empty upload", 400);
  const contentType = request.headers.get("content-type") || "application/octet-stream";
  await env.BUCKET.put(key, request.body, { httpMetadata: { contentType } });
  return json({ ok: true, key });
}

async function handleMultipartStart(request, env) {
  let body;
  try { body = await request.json(); } catch { return errorJson("invalid request", 400); }
  const key = body && body.key;
  if (!validateKey(key) || key.endsWith("/")) return errorJson("invalid key", 400);
  const contentType = (body && body.contentType) || "application/octet-stream";
  const upload = await env.BUCKET.createMultipartUpload(key, {
    httpMetadata: { contentType },
  });
  return json({ uploadId: upload.uploadId, key });
}

async function handleMultipartPart(request, env) {
  const url = new URL(request.url);
  const key = url.searchParams.get("key") || "";
  const uploadId = url.searchParams.get("uploadId") || "";
  const partNumber = Number(url.searchParams.get("partNumber"));
  if (!validateKey(key) || !uploadId ||
      !Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10000) {
    return errorJson("invalid multipart part request", 400);
  }
  const length = Number(request.headers.get("content-length") || 0);
  if (length > MAX_PART_BYTES) return errorJson("part too large", 413);
  if (!request.body) return errorJson("empty part", 400);
  const upload = env.BUCKET.resumeMultipartUpload(key, uploadId);
  const part = await upload.uploadPart(partNumber, request.body);
  return json({ partNumber, etag: part.etag });
}

async function handleMultipartComplete(request, env) {
  let body;
  try { body = await request.json(); } catch { return errorJson("invalid request", 400); }
  const { key, uploadId, parts } = body || {};
  if (!validateKey(key) || !uploadId || !Array.isArray(parts) || parts.length === 0) {
    return errorJson("invalid complete request", 400);
  }
  const cleanParts = [];
  for (const part of parts) {
    if (!part || !Number.isInteger(part.partNumber) || typeof part.etag !== "string") {
      return errorJson("invalid part list", 400);
    }
    cleanParts.push({ partNumber: part.partNumber, etag: part.etag });
  }
  cleanParts.sort((a, b) => a.partNumber - b.partNumber);
  const upload = env.BUCKET.resumeMultipartUpload(key, uploadId);
  try {
    await upload.complete(cleanParts);
  } catch (err) {
    // Leave no orphaned multipart upload behind on failure.
    try { await upload.abort(); } catch { /* already gone */ }
    return errorJson("could not complete upload, please retry", 400);
  }
  return json({ ok: true, key });
}

async function handleMultipartAbort(request, env) {
  let body;
  try { body = await request.json(); } catch { return errorJson("invalid request", 400); }
  const { key, uploadId } = body || {};
  if (!validateKey(key) || !uploadId) return errorJson("invalid abort request", 400);
  const upload = env.BUCKET.resumeMultipartUpload(key, uploadId);
  try { await upload.abort(); } catch { /* abort is best-effort */ }
  return json({ ok: true });
}

async function handleDelete(request, env) {
  let body;
  try { body = await request.json(); } catch { return errorJson("invalid request", 400); }
  const keys = body && body.keys;
  if (!Array.isArray(keys) || keys.length === 0) return errorJson("no files selected", 400);
  if (keys.length > MAX_DELETE_KEYS) return errorJson("too many files at once", 400);
  for (const key of keys) {
    if (!validateKey(key)) return errorJson("invalid key", 400);
  }
  // Expand folder keys (ending in "/") to every object under the prefix.
  const toDelete = [];
  for (const key of keys) {
    if (key.endsWith("/")) {
      let cursor;
      do {
        const page = await env.BUCKET.list({ prefix: key, limit: 1000, cursor });
        for (const obj of page.objects) toDelete.push(obj.key);
        cursor = page.truncated ? page.cursor : undefined;
      } while (cursor);
    } else {
      toDelete.push(key);
    }
  }
  for (let i = 0; i < toDelete.length; i += 1000) {
    await env.BUCKET.delete(toDelete.slice(i, i + 1000));
  }
  return json({ ok: true, deleted: toDelete.length });
}

async function handleCreateFolder(request, env) {
  let body;
  try { body = await request.json(); } catch { return errorJson("invalid request", 400); }
  let prefix = (body && body.prefix) || "";
  if (prefix && !prefix.endsWith("/")) prefix += "/";
  if (!prefix || !validatePrefix(prefix)) return errorJson("invalid folder name", 400);
  await env.BUCKET.put(`${prefix}.komashare-folder`, new Uint8Array(0));
  return json({ ok: true, prefix });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

const ADMIN_ROUTES = new Set([
  "POST /api/upload",
  "POST /api/upload/start",
  "POST /api/upload/part",
  "POST /api/upload/complete",
  "POST /api/upload/abort",
  "POST /api/delete",
  "POST /api/folder",
]);

const VIEWER_ROUTES = new Set([
  "GET /api/me",
  "GET /api/list",
  "GET /api/download",
  "POST /api/batch-download",
  "GET /api/zip/list",
  "GET /api/zip/download",
  "POST /api/logout",
]);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const route = `${request.method} ${url.pathname}`;

    if (!env.BUCKET || !env.VIEWER_PASSWORD || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
      return errorJson(
        "server not configured: set BUCKET binding and VIEWER_PASSWORD, " +
        "ADMIN_PASSWORD, SESSION_SECRET secrets", 500);
    }

    if (route === "GET /" || route === "GET /index.html") {
      return new Response(INDEX_HTML, {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          ...securityHeaders(),
        },
      });
    }

    if (!url.pathname.startsWith("/api/")) return errorJson("not found", 404);

    // CSRF guard: state-changing requests must carry a custom header, which
    // cross-site forms cannot set. Combined with SameSite=Lax cookies.
    if (request.method === "POST" && request.headers.get("x-komashare") !== "1") {
      return errorJson("missing request header", 403);
    }

    if (route === "POST /api/login") return handleLogin(request, env);

    const session = await readSession(request, env);
    if (!session) return errorJson("not signed in", 401);

    if (ADMIN_ROUTES.has(route)) {
      if (session.role !== "admin") {
        return errorJson("admin password required for this action", 403);
      }
    } else if (!VIEWER_ROUTES.has(route)) {
      return errorJson("not found", 404);
    }

    switch (route) {
      case "GET /api/me": return json({ role: session.role });
      case "POST /api/logout":
        return json({ ok: true }, 200, {
          "set-cookie": `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`,
        });
      case "GET /api/list": return handleList(request, env);
      case "GET /api/download": return handleDownload(request, env);
      case "POST /api/batch-download": return handleBatchDownload(request, env);
      case "GET /api/zip/list": return handleZipList(request, env);
      case "GET /api/zip/download": return handleZipEntryDownload(request, env);
      case "POST /api/upload": return handleUpload(request, env);
      case "POST /api/upload/start": return handleMultipartStart(request, env);
      case "POST /api/upload/part": return handleMultipartPart(request, env);
      case "POST /api/upload/complete": return handleMultipartComplete(request, env);
      case "POST /api/upload/abort": return handleMultipartAbort(request, env);
      case "POST /api/delete": return handleDelete(request, env);
      case "POST /api/folder": return handleCreateFolder(request, env);
      default: return errorJson("not found", 404);
    }
  },
};

// ---------------------------------------------------------------------------
// Web UI (single page, vanilla JS, English / Chinese toggle)
// ---------------------------------------------------------------------------

const INDEX_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KomaShare</title>
<style>
  :root { color-scheme: light dark; --accent:#2563eb; --border:#d4d4d8; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin:0;
         background:#f4f4f5; color:#18181b; }
  @media (prefers-color-scheme: dark) {
    body { background:#18181b; color:#fafafa; }
    .card, table { background:#27272a !important; }
    th, td { border-color:#3f3f46 !important; }
    input[type=password], input[type=text] { background:#18181b; color:#fafafa; border-color:#52525b; }
  }
  header { display:flex; align-items:center; gap:12px; padding:14px 20px;
           border-bottom:1px solid var(--border); }
  header h1 { font-size:20px; margin:0; }
  header .spacer { flex:1; }
  main { max-width:960px; margin:24px auto; padding:0 16px 48px; }
  .card { background:#fff; border:1px solid var(--border); border-radius:12px; padding:20px; }
  button { background:var(--accent); color:#fff; border:0; border-radius:8px;
           padding:8px 14px; cursor:pointer; font-size:14px; }
  button.secondary { background:transparent; color:inherit; border:1px solid var(--border); }
  button.danger { background:#dc2626; }
  button:disabled { opacity:.5; cursor:default; }
  input[type=password], input[type=text] { padding:9px 12px; border:1px solid var(--border);
           border-radius:8px; font-size:15px; width:100%; }
  table { width:100%; border-collapse:collapse; background:#fff; border-radius:12px;
          overflow:hidden; }
  th, td { text-align:left; padding:10px 12px; border-bottom:1px solid #e4e4e7;
           font-size:14px; vertical-align:middle; }
  .toolbar { display:flex; flex-wrap:wrap; gap:8px; margin:16px 0; align-items:center; }
  .crumbs { font-size:14px; margin:4px 0 0; }
  .crumbs a { color:var(--accent); text-decoration:none; cursor:pointer; }
  .badge { font-size:12px; border:1px solid var(--border); border-radius:999px; padding:2px 10px; }
  .error { color:#dc2626; min-height:20px; font-size:14px; }
  .muted { opacity:.65; font-size:13px; }
  #dropzone { border:2px dashed var(--border); border-radius:12px; padding:18px;
              text-align:center; margin:16px 0; display:none; }
  #dropzone.over { border-color:var(--accent); }
  progress { width:100%; height:14px; display:none; margin:10px 0; }
  .modal-bg { position:fixed; inset:0; background:rgba(0,0,0,.5); display:none;
              align-items:center; justify-content:center; padding:16px; }
  .modal { max-width:720px; width:100%; max-height:85vh; overflow:auto; }
  a.file { color:inherit; text-decoration:none; cursor:pointer; }
  a.file:hover { text-decoration:underline; }
</style>
</head>
<body>
<header>
  <h1>KomaShare</h1>
  <span class="badge" id="roleBadge" style="display:none"></span>
  <div class="spacer"></div>
  <button class="secondary" id="langBtn" type="button">中文</button>
  <button class="secondary" id="logoutBtn" type="button" style="display:none"></button>
</header>
<main>
  <section id="loginView" class="card" style="max-width:420px;margin:48px auto;">
    <h2 id="loginTitle" style="margin-top:0"></h2>
    <p class="muted" id="loginHint"></p>
    <form id="loginForm">
      <input type="password" id="password" autocomplete="current-password" required>
      <p class="error" id="loginError"></p>
      <button type="submit" id="loginBtn" style="width:100%"></button>
    </form>
  </section>

  <section id="appView" style="display:none">
    <nav class="crumbs" id="crumbs"></nav>
    <div class="toolbar">
      <button id="batchBtn" type="button"></button>
      <span id="adminTools" style="display:none; gap:8px; flex-wrap:wrap;">
        <button class="secondary" id="uploadBtn" type="button"></button>
        <button class="secondary" id="folderUploadBtn" type="button"></button>
        <button class="secondary" id="newFolderBtn" type="button"></button>
        <button class="danger" id="deleteBtn" type="button"></button>
      </span>
      <span class="muted" id="selInfo"></span>
    </div>
    <div id="dropzone"></div>
    <progress id="progress" max="100" value="0"></progress>
    <p class="muted" id="status"></p>
    <table>
      <thead><tr>
        <th style="width:36px"><input type="checkbox" id="selectAll"></th>
        <th id="thName"></th><th id="thSize" style="width:110px"></th>
        <th id="thDate" style="width:170px"></th><th style="width:150px"></th>
      </tr></thead>
      <tbody id="rows"></tbody>
    </table>
    <p><button class="secondary" id="moreBtn" type="button" style="display:none"></button></p>
    <input type="file" id="fileInput" multiple style="display:none">
    <input type="file" id="folderInput" webkitdirectory style="display:none">
  </section>
</main>

<div class="modal-bg" id="zipModalBg">
  <div class="card modal">
    <h3 id="zipTitle" style="margin-top:0"></h3>
    <table><tbody id="zipRows"></tbody></table>
    <p><button class="secondary" id="zipClose" type="button"></button></p>
  </div>
</div>

<script>
"use strict";
var STR = {
  en: { login:"Sign in", hint:"Enter the viewer password to browse and download, or the admin password to manage files.",
    password:"Password", signIn:"Sign in", wrong:"Incorrect password.", logout:"Sign out",
    viewer:"Viewer (read-only)", admin:"Admin", home:"Home", download:"Download",
    batch:"Download selected as ZIP", upload:"Upload files", folderUpload:"Upload folder",
    newFolder:"New folder", del:"Delete selected", name:"Name", size:"Size", date:"Uploaded",
    preview:"Preview ZIP", drop:"Drag & drop files here to upload", selected:" selected",
    confirmDelete:"Delete the selected items? This cannot be undone.",
    folderPrompt:"Folder name:", empty:"This folder is empty.", more:"Load more",
    uploading:"Uploading ", done:"Done.", failed:"Failed: ", close:"Close",
    zipContents:"Contents of ", unsupported:"unsupported", tooMany:"Too many failed attempts. Wait a few minutes and try again." },
  zh: { login:"登录", hint:"输入查看密码可浏览和下载；输入管理员密码可管理文件。",
    password:"密码", signIn:"登录", wrong:"密码不正确。", logout:"退出登录",
    viewer:"查看者（只读）", admin:"管理员", home:"根目录", download:"下载",
    batch:"打包下载所选 (ZIP)", upload:"上传文件", folderUpload:"上传文件夹",
    newFolder:"新建文件夹", del:"删除所选", name:"名称", size:"大小", date:"上传时间",
    preview:"预览 ZIP", drop:"把文件拖到这里上传", selected:" 项已选",
    confirmDelete:"确定删除所选项目吗？此操作不可恢复。",
    folderPrompt:"文件夹名称：", empty:"这个文件夹是空的。", more:"加载更多",
    uploading:"正在上传 ", done:"完成。", failed:"失败：", close:"关闭",
    zipContents:"压缩包内容：", unsupported:"不支持", tooMany:"尝试次数过多，请等几分钟再试。" }
};
var lang = localStorage.getItem("ks_lang") || "en";
var role = null, prefix = "", cursor = null;
function t(k) { return STR[lang][k]; }
function $(id) { return document.getElementById(id); }
function esc(s) { return String(s).replace(/[&<>"']/g, function(c) {
  return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]; }); }
function fmtSize(n) {
  if (n == null) return "";
  var units = ["B","KB","MB","GB","TB"], i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + " " + units[i];
}
function applyLang() {
  $("langBtn").textContent = lang === "en" ? "中文" : "EN";
  $("loginTitle").textContent = t("login");
  $("loginHint").textContent = t("hint");
  $("password").placeholder = t("password");
  $("loginBtn").textContent = t("signIn");
  $("logoutBtn").textContent = t("logout");
  $("batchBtn").textContent = t("batch");
  $("uploadBtn").textContent = t("upload");
  $("folderUploadBtn").textContent = t("folderUpload");
  $("newFolderBtn").textContent = t("newFolder");
  $("deleteBtn").textContent = t("del");
  $("thName").textContent = t("name");
  $("thSize").textContent = t("size");
  $("thDate").textContent = t("date");
  $("dropzone").textContent = t("drop");
  $("moreBtn").textContent = t("more");
  $("zipClose").textContent = t("close");
  if (role) $("roleBadge").textContent = role === "admin" ? t("admin") : t("viewer");
}
$("langBtn").onclick = function() {
  lang = lang === "en" ? "zh" : "en";
  localStorage.setItem("ks_lang", lang);
  applyLang();
  if (role) loadList(prefix);
};
function api(path, opts) {
  opts = opts || {};
  opts.headers = Object.assign({ "x-komashare": "1" }, opts.headers || {});
  return fetch(path, opts).then(function(res) {
    return res.json().catch(function() { return {}; }).then(function(data) {
      if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
      return data;
    });
  });
}
function showApp() {
  $("loginView").style.display = "none";
  $("appView").style.display = "block";
  $("logoutBtn").style.display = "";
  $("roleBadge").style.display = "";
  var isAdmin = role === "admin";
  $("adminTools").style.display = isAdmin ? "inline-flex" : "none";
  $("dropzone").style.display = isAdmin ? "block" : "none";
  applyLang();
  loadList("");
}
$("loginForm").onsubmit = function(ev) {
  ev.preventDefault();
  $("loginError").textContent = "";
  api("/api/login", { method:"POST", headers:{"content-type":"application/json"},
    body: JSON.stringify({ password: $("password").value }) })
  .then(function(data) { role = data.role; $("password").value = ""; showApp(); })
  .catch(function(err) {
    $("loginError").textContent = /too many/i.test(err.message) ? t("tooMany") : t("wrong");
  });
};
$("logoutBtn").onclick = function() {
  api("/api/logout", { method:"POST" }).then(function() { location.reload(); });
};
function renderCrumbs() {
  var parts = prefix ? prefix.split("/").filter(Boolean) : [];
  var html = '<a data-prefix="">' + esc(t("home")) + "</a>";
  var acc = "";
  parts.forEach(function(part) {
    acc += part + "/";
    html += " / " + '<a data-prefix="' + esc(acc) + '">' + esc(part) + "</a>";
  });
  $("crumbs").innerHTML = html;
  Array.prototype.forEach.call($("crumbs").querySelectorAll("a"), function(a) {
    a.onclick = function() { loadList(a.getAttribute("data-prefix")); };
  });
}
function selectedKeys() {
  return Array.prototype.map.call(
    document.querySelectorAll(".sel:checked"),
    function(box) { return box.getAttribute("data-key"); });
}
function updateSelInfo() {
  var n = selectedKeys().length;
  $("selInfo").textContent = n ? n + t("selected") : "";
}
function loadList(newPrefix, append) {
  prefix = newPrefix || "";
  if (!append) cursor = null;
  var path = "/api/list?prefix=" + encodeURIComponent(prefix) +
    (cursor ? "&cursor=" + encodeURIComponent(cursor) : "");
  api(path).then(function(data) {
    renderCrumbs();
    var rows = "";
    if (!append) {
      data.folders.forEach(function(f) {
        rows += "<tr><td><input type=checkbox class=sel data-key=\\"" + esc(f.key) + "\\"></td>" +
          "<td><a class=file data-folder=\\"" + esc(f.key) + "\\">📁 " + esc(f.name) + "</a></td>" +
          "<td></td><td></td><td></td></tr>";
      });
    }
    data.files.forEach(function(f) {
      var isZip = /\\.zip$/i.test(f.name);
      rows += "<tr><td><input type=checkbox class=sel data-key=\\"" + esc(f.key) + "\\"></td>" +
        "<td>📄 " + esc(f.name) + "</td><td>" + fmtSize(f.size) + "</td>" +
        "<td>" + (f.uploaded ? esc(f.uploaded.slice(0, 10)) : "") + "</td><td>" +
        '<a href="/api/download?key=' + encodeURIComponent(f.key) + '">' + esc(t("download")) + "</a>" +
        (isZip ? ' &nbsp;<a class=file data-zip="' + esc(f.key) + '">' + esc(t("preview")) + "</a>" : "") +
        "</td></tr>";
    });
    if (!append && !data.folders.length && !data.files.length) {
      rows = '<tr><td colspan="5" class="muted">' + esc(t("empty")) + "</td></tr>";
    }
    if (append) $("rows").innerHTML += rows; else $("rows").innerHTML = rows;
    cursor = data.cursor;
    $("moreBtn").style.display = data.truncated ? "" : "none";
    $("selectAll").checked = false;
    updateSelInfo();
    bindRowEvents();
  }).catch(function(err) { $("status").textContent = t("failed") + err.message; });
}
function bindRowEvents() {
  Array.prototype.forEach.call(document.querySelectorAll("[data-folder]"), function(a) {
    a.onclick = function() { loadList(a.getAttribute("data-folder")); };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-zip]"), function(a) {
    a.onclick = function() { previewZip(a.getAttribute("data-zip")); };
  });
  Array.prototype.forEach.call(document.querySelectorAll(".sel"), function(box) {
    box.onchange = updateSelInfo;
  });
}
$("moreBtn").onclick = function() { loadList(prefix, true); };
$("selectAll").onchange = function() {
  var checked = $("selectAll").checked;
  Array.prototype.forEach.call(document.querySelectorAll(".sel"), function(box) {
    box.checked = checked;
  });
  updateSelInfo();
};
$("batchBtn").onclick = function() {
  var keys = selectedKeys().filter(function(k) { return k.slice(-1) !== "/"; });
  if (!keys.length) return;
  fetch("/api/batch-download", { method:"POST",
    headers:{ "content-type":"application/json", "x-komashare":"1" },
    body: JSON.stringify({ keys: keys }) })
  .then(function(res) {
    if (!res.ok) return res.json().then(function(d) { throw new Error(d.error || res.status); });
    return res.blob();
  })
  .then(function(blob) {
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "komashare-download.zip";
    a.click();
    setTimeout(function() { URL.revokeObjectURL(a.href); }, 5000);
  })
  .catch(function(err) { $("status").textContent = t("failed") + err.message; });
};
function previewZip(key) {
  api("/api/zip/list?key=" + encodeURIComponent(key)).then(function(data) {
    $("zipTitle").textContent = t("zipContents") + key.split("/").pop();
    $("zipRows").innerHTML = data.entries.map(function(e) {
      var action = e.supported
        ? '<a href="/api/zip/download?key=' + encodeURIComponent(key) +
          "&entry=" + encodeURIComponent(e.name) + '">' + esc(t("download")) + "</a>"
        : '<span class="muted">' + esc(t("unsupported")) + "</span>";
      return "<tr><td>" + esc(e.name) + "</td><td>" + fmtSize(e.size) +
        "</td><td>" + action + "</td></tr>";
    }).join("");
    $("zipModalBg").style.display = "flex";
  }).catch(function(err) { $("status").textContent = t("failed") + err.message; });
}
$("zipClose").onclick = function() { $("zipModalBg").style.display = "none"; };
$("zipModalBg").onclick = function(ev) {
  if (ev.target === $("zipModalBg")) $("zipModalBg").style.display = "none";
};
// --- Admin: upload (single + chunked multipart), folder upload, delete ---
function xhrSend(method, path, body, contentType, onProgress) {
  return new Promise(function(resolve, reject) {
    var xhr = new XMLHttpRequest();
    xhr.open(method, path);
    xhr.setRequestHeader("x-komashare", "1");
    if (contentType) xhr.setRequestHeader("content-type", contentType);
    xhr.upload.onprogress = function(ev) {
      if (ev.lengthComputable && onProgress) onProgress(ev.loaded / ev.total);
    };
    xhr.onload = function() {
      var data = {};
      try { data = JSON.parse(xhr.responseText); } catch (e) { /* ignore */ }
      if (xhr.status >= 200 && xhr.status < 300) resolve(data);
      else reject(new Error(data.error || ("HTTP " + xhr.status)));
    };
    xhr.onerror = function() { reject(new Error("network error")); };
    xhr.send(body);
  });
}
var CHUNK_THRESHOLD = 20 * 1024 * 1024;
var PART_SIZE = 10 * 1024 * 1024;
function uploadOne(file, key, onProgress) {
  if (file.size <= CHUNK_THRESHOLD) {
    return xhrSend("POST", "/api/upload?key=" + encodeURIComponent(key),
      file, file.type || "application/octet-stream", onProgress);
  }
  var uploadId = null;
  return api("/api/upload/start", { method:"POST",
      headers:{"content-type":"application/json"},
      body: JSON.stringify({ key: key, contentType: file.type || "application/octet-stream" }) })
    .then(function(data) {
      uploadId = data.uploadId;
      var parts = [];
      var totalParts = Math.ceil(file.size / PART_SIZE);
      var chain = Promise.resolve();
      for (var i = 0; i < totalParts; i++) {
        (function(partIndex) {
          chain = chain.then(function() {
            var blob = file.slice(partIndex * PART_SIZE, (partIndex + 1) * PART_SIZE);
            var attempt = function(retriesLeft) {
              return xhrSend("POST",
                "/api/upload/part?key=" + encodeURIComponent(key) +
                "&uploadId=" + encodeURIComponent(uploadId) +
                "&partNumber=" + (partIndex + 1),
                blob, "application/octet-stream",
                function(frac) { onProgress((partIndex + frac) / totalParts); })
              .catch(function(err) {
                if (retriesLeft > 0) return attempt(retriesLeft - 1);
                throw err;
              });
            };
            return attempt(2).then(function(part) { parts.push(part); });
          });
        })(i);
      }
      return chain.then(function() {
        return api("/api/upload/complete", { method:"POST",
          headers:{"content-type":"application/json"},
          body: JSON.stringify({ key: key, uploadId: uploadId, parts: parts }) });
      });
    })
    .catch(function(err) {
      if (uploadId) {
        api("/api/upload/abort", { method:"POST",
          headers:{"content-type":"application/json"},
          body: JSON.stringify({ key: key, uploadId: uploadId }) }).catch(function() {});
      }
      throw err;
    });
}
function uploadFiles(fileList) {
  var files = Array.prototype.slice.call(fileList);
  if (!files.length) return;
  var bar = $("progress");
  bar.style.display = "block";
  var chain = Promise.resolve();
  files.forEach(function(file, idx) {
    chain = chain.then(function() {
      var rel = file.webkitRelativePath || file.name;
      $("status").textContent = t("uploading") + rel +
        " (" + (idx + 1) + "/" + files.length + ")";
      return uploadOne(file, prefix + rel, function(frac) {
        bar.value = Math.round(((idx + frac) / files.length) * 100);
      });
    });
  });
  chain.then(function() {
    $("status").textContent = t("done");
    bar.style.display = "none"; bar.value = 0;
    loadList(prefix);
  }).catch(function(err) {
    $("status").textContent = t("failed") + err.message;
    bar.style.display = "none"; bar.value = 0;
    loadList(prefix);
  });
}
$("uploadBtn").onclick = function() { $("fileInput").click(); };
$("folderUploadBtn").onclick = function() { $("folderInput").click(); };
$("fileInput").onchange = function() { uploadFiles($("fileInput").files); $("fileInput").value = ""; };
$("folderInput").onchange = function() { uploadFiles($("folderInput").files); $("folderInput").value = ""; };
var dz = $("dropzone");
dz.ondragover = function(ev) { ev.preventDefault(); dz.classList.add("over"); };
dz.ondragleave = function() { dz.classList.remove("over"); };
dz.ondrop = function(ev) {
  ev.preventDefault(); dz.classList.remove("over");
  uploadFiles(ev.dataTransfer.files);
};
$("deleteBtn").onclick = function() {
  var keys = selectedKeys();
  if (!keys.length || !confirm(t("confirmDelete"))) return;
  api("/api/delete", { method:"POST", headers:{"content-type":"application/json"},
    body: JSON.stringify({ keys: keys }) })
  .then(function() { loadList(prefix); })
  .catch(function(err) { $("status").textContent = t("failed") + err.message; });
};
$("newFolderBtn").onclick = function() {
  var name = prompt(t("folderPrompt"));
  if (!name) return;
  api("/api/folder", { method:"POST", headers:{"content-type":"application/json"},
    body: JSON.stringify({ prefix: prefix + name }) })
  .then(function() { loadList(prefix); })
  .catch(function(err) { $("status").textContent = t("failed") + err.message; });
};
applyLang();
api("/api/me").then(function(data) { role = data.role; showApp(); })
  .catch(function() { /* stay on login */ });
</script>
</body>
</html>
`;
