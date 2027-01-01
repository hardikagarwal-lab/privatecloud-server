require("dotenv").config();

const express = require("express");
const cors = require("cors");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { Readable } = require("stream");
const { rateLimit } = require("express-rate-limit");
const { createClient } = require("@supabase/supabase-js");
const {
  loginLimiter,
  createLoginHandler,
  authenticate,
  authenticateFileRequest,
  createFileTicket,
  verifyTunnelSecret
} = require("./auth");

const REQUIRED_ENV = [
  "SESSION_SECRET",
  "PIN_SALT",
  "PIN_HASH",
  "SUPABASE_URL",
  "SUPABASE_SECRET_KEY"
];

for (const key of REQUIRED_ENV) {
  if (!process.env[key] || process.env[key].includes("PASTE_YOUR_")) {
    console.error(`Missing or placeholder environment variable: ${key}`);
    process.exit(1);
  }
}

const app = express();
app.set("trust proxy", 1);

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "0.0.0.0";
const SERVER_ROLE = (process.env.SERVER_ROLE || "render").toLowerCase();
const IS_PC = SERVER_ROLE === "pc";
const BACKUP_SERVER_URL = (process.env.BACKUP_SERVER_URL || "https://privatecloud-server.onrender.com").replace(/\/+$/, "");
const ROOT = path.join(__dirname, "..");

const MEDIA_DIR = IS_PC ? path.join(ROOT, "media") : path.join(__dirname, "media");
fs.mkdirSync(MEDIA_DIR, { recursive: true });
const STICKERS_DIR = IS_PC ? path.join(ROOT, "stickers") : path.join(__dirname, "stickers");
fs.mkdirSync(STICKERS_DIR, { recursive: true });

const NTFY_PUSH_URL = (process.env.NTFY_PUSH_URL || "").trim();

// Sequential FIFO queue for ntfy.sh so rapid 2-3 message bursts never collide or drop
const ntfyQueue = [];
let ntfyDraining = false;

function enqueueNtfyPush(packet) {
  if (!NTFY_PUSH_URL) return;
  if (packet.topic !== "hardik_invite_992" && packet.topic !== "hardik_sync_992") return;
  const msg = String(packet.message || "");
  if (msg.startsWith("WIPE||")) {
    ntfyQueue.push({
      title: "PrivateCloud Alert",
      priority: "4",
      body: "⚠️ Chat was wiped",
      attempts: 0
    });
    drainNtfyQueue();
    return;
  }

  const isStickerMsg = /(?:^|:\s*)STK\|\|[^<>\r\n]+\.(?:webp|png|gif)$/i.test(msg.trim());
  const isWhisperMsg = /(?:^|:\s*)(?:~W~|WHISP\|\|)/i.test(msg.trim());
  const moodMap = { love:"💖 Love", kissing:"💋 Kissing", angry:"😡 Angry", pouty:"🥺 Pouty", flirty:"🔥 Flirty", teasing:"😏 Teasing", shy:"🙈 Shy", crying:"😭 Crying", happy:"🥳 Happy", miss:"🫂 Missing U", sleepy:"😴 Sleepy", jealous:"😒 Jealous", slam:"💥 Slam", loud:"📢 Loud", heart:"💓 Heartbeat", gentle:"☁️ Gentle" };
  const cleanNtfyMsg = msg.replace(/(?:~M:([a-z]+)~|BEFX\|\|([a-z]+)\|\|)/i, (_, m1, m2) => {
    const k = (m1 || m2 || "").toLowerCase();
    return "[" + (moodMap[k] || k) + "] ";
  });
  let body = process.env.NTFY_DISCREET === "1" ? "New update" : (isStickerMsg ? "Sticker" : (isWhisperMsg ? "🤫 Whisper message" : cleanNtfyMsg));
  if (!body && packet.attachment) {
    const t = String(packet.attachment.type || "").toLowerCase();
    if (t.startsWith("image/")) body = "New photo";
    else if (t.startsWith("video/")) body = "New video";
    else if (t.startsWith("audio/")) body = "New voice note";
    else body = "New attachment";
  }
  if (!body) return;

  ntfyQueue.push({
    title: packet.topic === "hardik_sync_992" ? "PrivateCloud Alert" : "PrivateCloud",
    priority: packet.topic === "hardik_sync_992" ? "3" : "4",
    body: body.slice(0, 500),
    attempts: 0
  });
  drainNtfyQueue();
}

async function drainNtfyQueue() {
  if (ntfyDraining) return;
  ntfyDraining = true;
  try {
    while (ntfyQueue.length > 0) {
      const item = ntfyQueue[0];
      let delivered = false;
      const ctrl = new AbortController();
      const tid = setTimeout(() => ctrl.abort(), 6000);
      try {
        const r = await fetch(NTFY_PUSH_URL, {
          method: "POST",
          headers: {
            "Priority": item.priority
          },
          body: item.body,
          signal: ctrl.signal
        });
        if (r.ok) {
          delivered = true;
        } else {
          console.warn(`NTFY_HTTP_${r.status} (attempt ${item.attempts + 1})`);
        }
      } catch (err) {
        console.warn(`NTFY_ERR (attempt ${item.attempts + 1}):`, err.message || err);
      } finally {
        clearTimeout(tid);
      }

      if (delivered) {
        ntfyQueue.shift();
        if (ntfyQueue.length > 0) {
          await new Promise(r => setTimeout(r, 350));
        }
      } else {
        item.attempts++;
        if (item.attempts >= 4) {
          console.error("NTFY_DROPPED after 4 attempts:", item.body.slice(0, 60));
          ntfyQueue.shift();
        } else {
          await new Promise(r => setTimeout(r, item.attempts * 1200));
        }
      }
    }
  } finally {
    ntfyDraining = false;
  }
}

const MAX_UPLOAD_BYTES = (IS_PC ? 95 : 50) * 1024 * 1024;
const MAX_CHUNKED_TOTAL_BYTES = (IS_PC ? 2048 : 50) * 1024 * 1024;
const RETENTION_SEC = 7 * 24 * 60 * 60;
const CHUNK_STALE_MS = 6 * 60 * 60 * 1000;
const RENDER_DISK_CAP_BYTES = 400 * 1024 * 1024;
const SSE_TICKET_MS = 10 * 60 * 1000;

const ALLOWED_TOPICS = new Set([
  "hardik_invite_992",
  "hardik_reply_992",
  "hardik_sync_992",
  "hardik_ctrl_992"
]);

function isValidTopic(topic) {
  return ALLOWED_TOPICS.has(topic);
}

function areValidTopics(topics) {
  return topics.length > 0 && topics.every(isValidTopic);
}

function createSseTicket() {
  const payload = Buffer.from(JSON.stringify({ exp: Date.now() + SSE_TICKET_MS })).toString("base64url");
  const sig = crypto.createHmac("sha256", process.env.SESSION_SECRET).update("sse:" + payload).digest("base64url");
  return { ticket: payload + "." + sig, expiresIn: SSE_TICKET_MS };
}

const STICKER_TICKET_MS = 24 * 60 * 60 * 1000;

function createStickerTicket() {
  const payload = Buffer.from(JSON.stringify({ exp: Date.now() + STICKER_TICKET_MS })).toString("base64url");
  const sig = crypto.createHmac("sha256", process.env.SESSION_SECRET).update("stk:" + payload).digest("base64url");
  return { ticket: payload + "." + sig, expiresIn: STICKER_TICKET_MS };
}

function verifyStickerTicket(ticket) {
  try {
    if (typeof ticket !== "string") return false;
    const parts = ticket.split(".");
    if (parts.length !== 2) return false;
    const expected = crypto.createHmac("sha256", process.env.SESSION_SECRET).update("stk:" + parts[0]).digest();
    const actual = Buffer.from(parts[1], "base64url");
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return false;
    const payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    return Number.isFinite(payload.exp) && payload.exp > Date.now();
  } catch (_) {
    return false;
  }
}

function isSafeStickerName(name) {
  if (typeof name !== "string" || !name || name.length > 180) return false;
  if (name.startsWith(".") || name.includes("/") || name.includes("\\") || name.includes("..")) return false;
  return /\.(webp|png|gif)$/i.test(name);
}

function stickerMime(name) {
  const ext = path.extname(name).toLowerCase();
  if (ext === ".webp") return "image/webp";
  if (ext === ".gif") return "image/gif";
  return "image/png";
}

function verifySseTicket(ticket) {
  try {
    if (typeof ticket !== "string") return false;
    const parts = ticket.split(".");
    if (parts.length !== 2) return false;
    const expected = crypto.createHmac("sha256", process.env.SESSION_SECRET).update("sse:" + parts[0]).digest();
    const actual = Buffer.from(parts[1], "base64url");
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return false;
    const payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    return Number.isFinite(payload.exp) && payload.exp > Date.now();
  } catch (_) {
    return false;
  }
}

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SECRET_KEY,
  { auth: { persistSession: false, autoRefreshToken: false } }
);

app.use(cors({
  origin: "*",
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: [
    "Content-Type",
    "Authorization",
    "Cache",
    "X-Idempotency-Key",
    "X-Tunnel-Secret",
    "Range"
  ],
  exposedHeaders: ["Content-Length", "Content-Range", "Accept-Ranges"]
}));

let lastHealthDbOkAt = 0;
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 3000,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many requests. Please try again shortly." }
});

const clients = new Set();

// Fast in-memory caches so sending, SSE, polling, and file serving never wait on Supabase round-trips
const recentPackets = [];
const recentEphemeral = [];
const recentIdemMap = new Map();
const recentFileMetaMap = new Map();

function rememberFileMeta(filename, att) {
  if (!filename || !att) return;
  recentFileMetaMap.set(filename, att);
  if (recentFileMetaMap.size > 1000) {
    const firstKey = recentFileMetaMap.keys().next().value;
    recentFileMetaMap.delete(firstKey);
  }
}

function recordRecentPacket(packet, idempotencyKey) {
  recentPackets.push(packet);
  if (recentPackets.length > 500) recentPackets.shift();
  if (idempotencyKey) {
    recentIdemMap.set(idempotencyKey, packet);
    if (recentIdemMap.size > 1000) {
      const firstKey = recentIdemMap.keys().next().value;
      recentIdemMap.delete(firstKey);
    }
  }
  if (packet.attachment && packet.attachment.url && packet.attachment.url.startsWith("/file/")) {
    rememberFileMeta(packet.attachment.url.slice(6), packet.attachment);
  }
}

async function persistMessageNow(record) {
  const delays = [600, 1500];
  for (let attempt = 0; attempt <= delays.length; attempt++) {
    try {
      const { error } = await supabase.from("messages").insert(record);
      if (!error || error.code === "23505") return true;
      throw error;
    } catch (err) {
      if (attempt === delays.length) {
        console.error("DB_PERSIST_SYNC_FAILED:", err.message || err);
        return false;
      }
      await new Promise(r => setTimeout(r, delays[attempt]));
    }
  }
  return false;
}

async function persistMessageToSupabase(record) {
  const delays = [1500, 4000, 8000];
  for (let attempt = 0; attempt <= delays.length; attempt++) {
    try {
      const { error } = await supabase.from("messages").insert(record);
      if (!error || error.code === "23505") return;
      throw error;
    } catch (err) {
      if (attempt === delays.length) {
        console.error("DB_PERSIST_FAILED:", err.message || err);
        return;
      }
      await new Promise(r => setTimeout(r, delays[attempt]));
    }
  }
}

function rowToPacket(row) {
  let attachment = null;
  if (row.attachment) {
    if (typeof row.attachment === "string") {
      try { attachment = JSON.parse(row.attachment); } catch (_) {}
    } else if (typeof row.attachment === "object") {
      attachment = row.attachment;
    }
  }
  return {
    id: row.id,
    time: Number(row.time),
    event: "message",
    topic: row.topic,
    message: row.message || "",
    ...(attachment ? { attachment } : {})
  };
}

async function getRegisteredPrimary() {
  const { data, error } = await supabase
    .from("app_state")
    .select("value, updated_at")
    .eq("key", "primary_url")
    .maybeSingle();

  if (error || !data) return { primaryUrl: null, updatedAt: 0 };
  return { primaryUrl: data.value, updatedAt: Number(data.updated_at) || 0 };
}

function streamLocalFile(req, res, localPath, contentType, disp) {
  const total = fs.statSync(localPath).size;
  res.setHeader("Content-Type", contentType);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Cache-Control", "private, max-age=3600");
  res.setHeader("Content-Disposition", disp);
  res.setHeader("Accept-Ranges", "bytes");

  const range = req.headers.range;
  if (range) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(range);
    if (!m) return res.status(416).setHeader("Content-Range", `bytes */${total}`).end();
    let start = m[1] ? parseInt(m[1], 10) : 0;
    let end = m[2] ? parseInt(m[2], 10) : total - 1;
    if (!m[1] && m[2]) {
      start = Math.max(0, total - parseInt(m[2], 10));
      end = total - 1;
    }
    if (start >= total || end >= total || start > end) {
      return res.status(416).setHeader("Content-Range", `bytes */${total}`).end();
    }
    res.status(206);
    res.setHeader("Content-Range", `bytes ${start}-${end}/${total}`);
    res.setHeader("Content-Length", end - start + 1);
    const stream = fs.createReadStream(localPath, { start, end });
    req.on("close", () => { try { stream.destroy(); } catch (_) {} });
    stream.on("error", () => { try { res.end(); } catch (_) {} });
    return stream.pipe(res);
  }

  res.status(200);
  res.setHeader("Content-Length", total);
  const stream = fs.createReadStream(localPath);
  req.on("close", () => { try { stream.destroy(); } catch (_) {} });
  stream.on("error", () => { try { res.end(); } catch (_) {} });
  return stream.pipe(res);
}

async function assembleChunks(uploadId, totalChunks, finalPath) {
  const out = fs.createWriteStream(finalPath);
  try {
    for (let i = 0; i < totalChunks; i++) {
      const partPath = path.join(MEDIA_DIR, `.chunk_${uploadId}_${i}`);
      await new Promise((resolve, reject) => {
        const inp = fs.createReadStream(partPath);
        inp.on("error", reject);
        out.once("error", reject);
        inp.on("end", resolve);
        inp.pipe(out, { end: false });
      });
    }
    await new Promise((resolve, reject) => {
      out.once("error", reject);
      out.end(resolve);
    });
  } catch (err) {
    try { out.destroy(); } catch (_) {}
    try { await fs.promises.unlink(finalPath); } catch (_) {}
    throw err;
  }

  for (let i = 0; i < totalChunks; i++) {
    fs.promises.unlink(path.join(MEDIA_DIR, `.chunk_${uploadId}_${i}`)).catch(() => {});
  }
}

app.get("/", (req, res) => {
  const f = path.join(ROOT, "frontend.html");
  if (fs.existsSync(f)) return res.sendFile(f);
  return res.json({ status: "online", service: "PrivateCloud", role: SERVER_ROLE });
});

app.get("/health", async (req, res) => {
  try {
    let error = null;
    if (Date.now() - lastHealthDbOkAt > 30000) {
      ({ error } = await supabase
      .from("app_state")
      .select("key")
      .limit(1));
      if (!error) lastHealthDbOkAt = Date.now();
    }

    if (error) {
      return res.status(503).json({
        status: "degraded",
        service: "PrivateCloud",
        role: SERVER_ROLE,
        db: "error",
        reason: error.message || "Supabase DB error"
      });
    }

    return res.json({
      status: "online",
      service: "PrivateCloud",
      role: SERVER_ROLE,
      db: "ok",
      media: IS_PC ? "local_disk_D" : "render_local_disk",
      supabaseStorage: "disabled",
      fastPush: true,
      retention: "7 days",
      chunkSizeMB: 90,
      maxUploadMB: Math.round(MAX_CHUNKED_TOTAL_BYTES / (1024 * 1024))
    });
  } catch (err) {
    return res.status(503).json({
      status: "degraded",
      service: "PrivateCloud",
      role: SERVER_ROLE,
      db: "unreachable",
      reason: (err && err.message) || "Supabase unreachable"
    });
  }
});

app.post(
  "/login",
  loginLimiter,
  express.json({ limit: "1kb" }),
  createLoginHandler(async () => {
    const info = await getRegisteredPrimary();
    return { primaryUrl: info.primaryUrl, role: SERVER_ROLE };
  })
);

app.post("/internal/register-primary", express.json({ limit: "2kb" }), async (req, res) => {
  try {
    if (!verifyTunnelSecret(req.get("x-tunnel-secret"))) {
      return res.status(401).json({ error: "Unauthorized" });
    }

    const rawUrl = String(req.body?.url || "").trim().replace(/\/+$/, "");
    let parsed;
    try { parsed = new URL(rawUrl); } catch (_) {
      return res.status(400).json({ error: "Invalid URL" });
    }

    if (parsed.protocol !== "https:" || !/^[a-z0-9-]+\.trycloudflare\.com$/i.test(parsed.hostname)) {
      return res.status(400).json({ error: "Only HTTPS trycloudflare.com URLs are allowed" });
    }

    const now = Date.now();
    const { error } = await supabase
      .from("app_state")
      .upsert({ key: "primary_url", value: rawUrl, updated_at: now }, { onConflict: "key" });

    if (error) throw error;
    return res.json({ ok: true, primaryUrl: rawUrl, updatedAt: now });
  } catch (err) {
    console.error("Primary registration error:", err.message || err);
    return res.status(500).json({ error: "Unable to save primary URL" });
  }
});

app.use(apiLimiter);

app.get("/file/:filename", authenticateFileRequest, async (req, res) => {
  try {
    const filename = req.params.filename;
    if (!/^[a-f0-9-]{36}(\.[a-z0-9]{1,12})?$/i.test(filename)) {
      return res.status(400).send("Invalid filename");
    }

    let att = recentFileMetaMap.get(filename) || null;
    if (!att) {
      const { data: record, error: dbErr } = await supabase
        .from("messages")
        .select("attachment")
        .eq("attachment->>url", "/file/" + filename)
        .limit(1)
        .maybeSingle();

      if (!dbErr && record && record.attachment) {
        att = typeof record.attachment === "string"
          ? JSON.parse(record.attachment)
          : record.attachment;
        rememberFileMeta(filename, att);
      }
    }

    if (!att) {
      return res.status(404).send("File not found or expired");
    }

    const contentType = att.type || "application/octet-stream";
    const safeName = String(att.name || filename).replace(/[^\w.\- ()]/g, "_");
    const disp = req.query.dl === "1" ? `attachment; filename="${safeName}"` : "inline";

    const localPath = path.join(MEDIA_DIR, filename);
    if (fs.existsSync(localPath)) {
      return streamLocalFile(req, res, localPath, contentType, disp);
    }

    if (IS_PC && att.storage === "render" && BACKUP_SERVER_URL) {
      const { ticket } = createFileTicket(filename);
      const fwdHeaders = {};
      if (req.headers.range) fwdHeaders.Range = req.headers.range;

      const upstream = await fetch(
        `${BACKUP_SERVER_URL}/file/${encodeURIComponent(filename)}?ticket=${encodeURIComponent(ticket)}`,
        { headers: fwdHeaders }
      );

      if (upstream.ok || upstream.status === 206) {
        res.status(upstream.status);
        res.setHeader("Content-Type", contentType);
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Cache-Control", "private, max-age=3600");
        res.setHeader("Content-Disposition", disp);

        for (const h of ["content-length", "content-range", "accept-ranges"]) {
          const val = upstream.headers.get(h);
          if (val) res.setHeader(h, val);
        }
        if (!res.getHeader("accept-ranges")) res.setHeader("Accept-Ranges", "bytes");

        if (!upstream.body) return res.end();
        const nodeStream = Readable.fromWeb(upstream.body);
        req.on("close", () => { try { nodeStream.destroy(); } catch (_) {} });
        nodeStream.on("error", () => { try { res.end(); } catch (_) {} });
        return nodeStream.pipe(res);
      }
      return res.status(404).send("File expired or cleared on Render");
    }

    if (!IS_PC && att.storage === "pc") {
      return res.status(503).send("Stored on PC D: drive (turn PC on to view)");
    }

    return res.status(404).send("File not found or expired");
  } catch (error) {
    console.error("Media serving error:", error.message || error);
    if (!res.headersSent) res.status(500).send("Unable to serve media");
  }
});

app.get("/:topics/sse", (req, res) => {
  const topics = req.params.topics.split(",");
  if (!areValidTopics(topics)) {
    return res.status(400).send("Invalid or unauthorized topic");
  }
  const ticket = typeof req.query.ticket === "string" ? req.query.ticket : "";
  if (!verifySseTicket(ticket)) {
    return res.status(401).send("Authentication required");
  }

  res.status(200);
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  if (typeof res.flushHeaders === "function") res.flushHeaders();

  const client = { res, topics };
  clients.add(client);
  res.write(": connected\n\n");

  const heartbeat = setInterval(() => {
    try { res.write(": ping\n\n"); } catch (_) { clearInterval(heartbeat); clients.delete(client); }
  }, 25000);

  req.on("close", () => {
    clearInterval(heartbeat);
    clients.delete(client);
  });
});

app.get("/stickers/file/:filename", (req, res) => {
  const filename = req.params.filename;
  if (!isSafeStickerName(filename)) return res.status(400).send("Invalid sticker name");
  const ticket = typeof req.query.ticket === "string" ? req.query.ticket : "";
  if (!verifyStickerTicket(ticket)) return res.status(401).send("Authentication required");
  const fullPath = path.join(STICKERS_DIR, filename);
  if (!fs.existsSync(fullPath)) return res.status(404).send("Sticker not found");
  res.setHeader("Content-Type", stickerMime(filename));
  res.setHeader("Cache-Control", "private, max-age=86400");
  res.setHeader("X-Content-Type-Options", "nosniff");
  return res.sendFile(fullPath);
});

app.use(authenticate);

app.get("/sse/ticket", (req, res) => {
  return res.json(createSseTicket());
});

app.get("/stickers/list", async (req, res) => {
  try {
    await fs.promises.mkdir(STICKERS_DIR, { recursive: true });
    const entries = await fs.promises.readdir(STICKERS_DIR);
    const items = [];
    for (const name of entries) {
      if (!isSafeStickerName(name)) continue;
      try {
        const st = await fs.promises.stat(path.join(STICKERS_DIR, name));
        if (st.isFile() && st.size > 0 && st.size <= 5 * 1024 * 1024) {
          items.push({ name, size: st.size, mtime: st.mtimeMs });
        }
      } catch (_) {}
    }
    items.sort((a, b) => b.mtime - a.mtime);
    const { ticket } = createStickerTicket();
    return res.json({ ticket, stickers: items.slice(0, 600), role: SERVER_ROLE });
  } catch (err) {
    console.error("Sticker list error:", err.message || err);
    return res.status(500).json({ error: "Unable to list stickers" });
  }
});

app.get("/cluster/primary", async (req, res) => {
  try {
    const info = await getRegisteredPrimary();
    return res.json({ ...info, role: SERVER_ROLE });
  } catch (_) {
    return res.status(500).json({ error: "Unable to read primary URL" });
  }
});

app.get("/file/:filename/ticket", (req, res) => {
  const filename = req.params.filename;
  if (!/^[a-f0-9-]{36}(\.[a-z0-9]{1,12})?$/i.test(filename)) {
    return res.status(400).json({ error: "Invalid filename" });
  }
  return res.json(createFileTicket(filename));
});

app.use(express.raw({
  type: "*/*",
  limit: MAX_UPLOAD_BYTES
}));

app.use((err, req, res, next) => {
  if (err && err.type === "entity.too.large") {
    return res.status(413).json({
      error: `Single request exceeds limit (${Math.round(MAX_UPLOAD_BYTES / (1024 * 1024))} MB)`
    });
  }
  return next(err);
});

app.post("/stickers/upload", async (req, res) => {
  try {
    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    if (!body.length || body.length > 5 * 1024 * 1024) {
      return res.status(413).json({ error: "Sticker must be under 5 MB" });
    }
    const rawName = path.basename(String(req.query.filename || "sticker.webp"))
      .replace(/[^\w.\- ()]/g, "_")
      .slice(0, 120);
    let ext = path.extname(rawName).toLowerCase();
    if (![".webp", ".png", ".gif"].includes(ext)) {
      const ct = String(req.get("content-type") || "").toLowerCase();
      ext = ct.includes("gif") ? ".gif" : (ct.includes("png") ? ".png" : ".webp");
    }
    const base = path.basename(rawName, path.extname(rawName)).replace(/^\.+/, "") || "sticker";
    let finalName = base + ext;
    await fs.promises.mkdir(STICKERS_DIR, { recursive: true });
    if (fs.existsSync(path.join(STICKERS_DIR, finalName))) {
      finalName = base + "_" + Date.now().toString(36) + ext;
    }
    await fs.promises.writeFile(path.join(STICKERS_DIR, finalName), body);
    return res.json({ ok: true, sticker: { name: finalName, size: body.length, mtime: Date.now() } });
  } catch (err) {
    console.error("Sticker upload error:", err.message || err);
    return res.status(500).json({ error: "Unable to save sticker" });
  }
});

app.post("/stickers/delete", async (req, res) => {
  try {
    const payload = JSON.parse(Buffer.isBuffer(req.body) ? req.body.toString("utf8") : "{}");
    const name = String(payload.name || "");
    if (!isSafeStickerName(name)) return res.status(400).json({ error: "Invalid sticker name" });
    await fs.promises.unlink(path.join(STICKERS_DIR, name)).catch(() => {});
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ error: "Unable to delete sticker" });
  }
});

app.post("/upload/chunk", async (req, res) => {
  try {
    if (!IS_PC) {
      return res.status(413).json({ error: "Chunked uploads over 50 MB are only supported on PC" });
    }
    const uploadId = String(req.query.uploadId || "").trim();
    const chunkIndex = parseInt(String(req.query.chunkIndex || ""), 10);
    const totalChunks = parseInt(String(req.query.totalChunks || ""), 10);

    if (!/^[A-Za-z0-9_-]{8,64}$/.test(uploadId)) {
      return res.status(400).json({ error: "Invalid uploadId" });
    }
    if (!Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > 30) {
      return res.status(400).json({ error: "Invalid totalChunks" });
    }
    if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= totalChunks) {
      return res.status(400).json({ error: "Invalid chunkIndex" });
    }

    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    if (!body.length) {
      return res.status(400).json({ error: "Empty chunk" });
    }

    await fs.promises.mkdir(MEDIA_DIR, { recursive: true });
    const partPath = path.join(MEDIA_DIR, `.chunk_${uploadId}_${chunkIndex}`);
    await fs.promises.writeFile(partPath, body);

    return res.json({ ok: true, uploadId, chunkIndex, size: body.length });
  } catch (err) {
    console.error("Chunk upload error:", err.message || err);
    return res.status(500).json({ error: "Unable to save chunk" });
  }
});

app.post("/upload/complete", async (req, res) => {
  try {
    if (!IS_PC) {
      return res.status(413).json({ error: "Chunked uploads over 50 MB are only supported on PC" });
    }

    const rawIdem = String(req.get("x-idempotency-key") || "").trim();
    const idempotencyKey = /^[A-Za-z0-9._:-]{8,128}$/.test(rawIdem) ? rawIdem : null;

    if (idempotencyKey && recentIdemMap.has(idempotencyKey)) {
      return res.json(recentIdemMap.get(idempotencyKey));
    }

    let payload = {};
    try {
      payload = JSON.parse(Buffer.isBuffer(req.body) ? req.body.toString("utf8") : "{}");
    } catch (_) {
      return res.status(400).json({ error: "Invalid JSON payload" });
    }

    const topic = String(payload.topic || "");
    const uploadId = String(payload.uploadId || "").trim();
    const totalChunks = parseInt(String(payload.totalChunks || ""), 10);

    if (!isValidTopic(topic)) return res.status(400).json({ error: "Invalid topic" });
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(uploadId)) return res.status(400).json({ error: "Invalid uploadId" });
    if (!Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > 30) {
      return res.status(400).json({ error: "Invalid totalChunks" });
    }

    let totalBytes = 0;
    for (let i = 0; i < totalChunks; i++) {
      const partPath = path.join(MEDIA_DIR, `.chunk_${uploadId}_${i}`);
      try {
        const st = await fs.promises.stat(partPath);
        totalBytes += st.size;
      } catch (_) {
        return res.status(400).json({ error: `Missing chunk ${i}` });
      }
    }

    if (totalBytes <= 0 || totalBytes > MAX_CHUNKED_TOTAL_BYTES) {
      return res.status(413).json({ error: `Total file exceeds ${Math.round(MAX_CHUNKED_TOTAL_BYTES / (1024 * 1024))} MB limit` });
    }

    const originalName = path.basename(String(payload.filename || "video.mp4"))
      .replace(/[^\w.\- ()]/g, "_")
      .slice(0, 120);
    const extension = path.extname(originalName)
      .toLowerCase()
      .replace(/[^a-z0-9.]/g, "")
      .slice(0, 12);

    const storedName = crypto.randomUUID() + extension;
    const finalPath = path.join(MEDIA_DIR, storedName);
    const contentType = String(payload.contentType || "application/octet-stream").slice(0, 120);

    await assembleChunks(uploadId, totalChunks, finalPath);

    const time = Math.floor(Date.now() / 1000);
    const id = crypto.randomUUID();
    const attachment = {
      name: originalName || storedName,
      type: contentType,
      url: "/file/" + storedName,
      storage: "pc"
    };

    const packet = { id, time, event: "message", topic, message: "", attachment };
    recordRecentPacket(packet, idempotencyKey);

    res.json(packet);
    broadcast(packet);
    enqueueNtfyPush(packet);
    persistMessageToSupabase({
      id,
      idempotency_key: idempotencyKey,
      topic,
      message: "",
      time,
      attachment
    });
  } catch (error) {
    console.error("Chunk complete error:", error.message || error);
    res.status(500).json({ error: "Unable to finalize chunked upload" });
  }
});

app.post("/:topic", async (req, res) => {
  try {
    const topic = req.params.topic;
    if (!isValidTopic(topic)) {
      return res.status(400).json({ error: "Invalid or unauthorized topic" });
    }

    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    const time = Math.floor(Date.now() / 1000);
    const id = crypto.randomUUID();

    if (String(req.get("cache") || "").toLowerCase() === "no" && !req.query.filename) {
      const packet = { id, time, event: "message", topic, message: body.toString("utf8") };
      recentEphemeral.push({ packet, ts: Date.now() });
      if (recentEphemeral.length > 100) recentEphemeral.shift();
      res.json(packet);
      broadcast(packet);
      return;
    }

    const rawIdem = String(req.get("x-idempotency-key") || "").trim();
    const idempotencyKey = /^[A-Za-z0-9._:-]{8,128}$/.test(rawIdem) ? rawIdem : null;

    if (idempotencyKey && recentIdemMap.has(idempotencyKey)) {
      return res.json(recentIdemMap.get(idempotencyKey));
    }

    let message = "";
    let attachment = null;

    if (req.query.filename && body.length > 0) {
      const originalName = path.basename(String(req.query.filename))
        .replace(/[^\w.\- ()]/g, "_")
        .slice(0, 120);

      const extension = path.extname(originalName)
        .toLowerCase()
        .replace(/[^a-z0-9.]/g, "")
        .slice(0, 12);

      const storedName = crypto.randomUUID() + extension;
      const contentType = req.get("content-type") || "application/octet-stream";

      await fs.promises.mkdir(MEDIA_DIR, { recursive: true });
      await fs.promises.writeFile(path.join(MEDIA_DIR, storedName), body);

      attachment = {
        name: originalName || storedName,
        type: contentType,
        url: "/file/" + storedName,
        storage: IS_PC ? "pc" : "render"
      };
    } else {
      message = body.toString("utf8");
    }

    const packet = {
      id,
      time,
      event: "message",
      topic,
      message,
      ...(attachment ? { attachment } : {})
    };

    const saved = await persistMessageNow({
      id,
      idempotency_key: idempotencyKey,
      topic,
      message,
      time,
      attachment
    });
    if (!saved) {
      return res.status(503).json({ error: "Database busy, retrying" });
    }

    recordRecentPacket(packet, idempotencyKey);
    res.json(packet);
    broadcast(packet);
    enqueueNtfyPush(packet);
  } catch (error) {
    console.error("Message upload error:", error.message || error);
    res.status(500).json({ error: "Unable to save message" });
  }
});

app.get("/:topics/json", async (req, res) => {
  try {
    const topics = req.params.topics.split(",");
    if (!areValidTopics(topics)) {
      return res.status(400).send("Invalid or unauthorized topic");
    }

    const since = String(req.query.since || "all");
    let sinceTime = 0;

    if (since === "all") {
      sinceTime = 0;
    } else if (/^\d+$/.test(since)) {
      sinceTime = Number(since);
    } else if (/^\d+m$/.test(since)) {
      sinceTime = Math.floor(Date.now() / 1000) - Number(since.slice(0, -1)) * 60;
    } else {
      sinceTime = Math.floor(Date.now() / 1000) - 1800;
    }

    let rows = [];
    try {
      const PAGE_SIZE = 1000;
      const MAX_PAGES = 5;
      let cursorSeq = null;
      for (let page = 0; page < MAX_PAGES; page++) {
        let q = supabase
          .from("messages")
          .select("seq, id, time, topic, message, attachment")
          .in("topic", topics)
          .gte("time", sinceTime)
          .order("seq", { ascending: false })
          .limit(PAGE_SIZE);
        if (cursorSeq !== null) q = q.lt("seq", cursorSeq);
        const { data, error } = await q;
        if (error) throw error;
        if (!data || !data.length) break;
        rows.push(...data);
        if (data.length < PAGE_SIZE) break;
        cursorSeq = data[data.length - 1].seq;
      }
      rows.reverse();
    } catch (dbErr) {
      console.error("History DB read warning:", dbErr.message || dbErr);
    }

    const seen = new Set();
    const output = [];
    for (const row of rows) {
      const pkt = rowToPacket(row);
      seen.add(pkt.id);
      output.push(pkt);
    }
    for (const pkt of recentPackets) {
      if (seen.has(pkt.id)) continue;
      if (!topics.includes(pkt.topic)) continue;
      if ((pkt.time || 0) < sinceTime) continue;
      seen.add(pkt.id);
      output.push(pkt);
    }

    if (since !== "all") {
      const epCutoff = Date.now() - 12000;
      for (const ep of recentEphemeral) {
        if (ep.ts < epCutoff) continue;
        if (seen.has(ep.packet.id)) continue;
        if (!topics.includes(ep.packet.topic)) continue;
        seen.add(ep.packet.id);
        output.push(ep.packet);
      }
    }
    res.type("text/plain").send(output.map(item => JSON.stringify(item)).join("\n"));
  } catch (error) {
    console.error("History error:", error.message || error);
    res.status(500).send("Unable to retrieve messages");
  }
});

function broadcast(packet) {
  const data = `data: ${JSON.stringify(packet)}\n\n`;
  for (const client of clients) {
    if (client.topics.includes(packet.topic)) {
      try { client.res.write(data); } catch (_) { clients.delete(client); }
    }
  }
}

async function cleanupOldMedia() {
  const cutoffSec = Math.floor(Date.now() / 1000) - RETENTION_SEC;
  try {
    const { data: expired, error } = await supabase
      .from("messages")
      .select("id, attachment")
      .not("attachment", "is", null)
      .lt("time", cutoffSec)
      .limit(100);

    if (!error && expired && expired.length) {
      const localIds = [];
      for (const row of expired) {
        const att = typeof row.attachment === "string"
          ? JSON.parse(row.attachment)
          : row.attachment;
        if (!att || !att.url || !att.url.startsWith("/file/")) continue;
        const owner = att.storage || "pc";
        if (owner !== SERVER_ROLE) continue;
        const fname = att.url.slice(6);
        try { fs.unlinkSync(path.join(MEDIA_DIR, fname)); } catch (_) {}
        localIds.push(row.id);
      }

      if (localIds.length) {
        await supabase.from("messages").update({ attachment: null }).in("id", localIds);
        console.log(`Cleaned up ${localIds.length} expired media file(s) on ${SERVER_ROLE}.`);
      }
    }

    if (fs.existsSync(MEDIA_DIR)) {
      const now = Date.now();
      const cutoffMs = now - RETENTION_SEC * 1000;
      const chunkCutoffMs = now - CHUNK_STALE_MS;
      const files = [];
      let totalBytes = 0;

      for (const f of fs.readdirSync(MEDIA_DIR)) {
        const full = path.join(MEDIA_DIR, f);
        try {
          const st = fs.statSync(full);
          if (!st.isFile()) continue;
          if (f.startsWith(".chunk_")) {
            if (st.mtimeMs < chunkCutoffMs) fs.unlinkSync(full);
            continue;
          }
          if (st.mtimeMs < cutoffMs) {
            fs.unlinkSync(full);
          } else {
            files.push({ full, size: st.size, mtimeMs: st.mtimeMs });
            totalBytes += st.size;
          }
        } catch (_) {}
      }

      if (!IS_PC && totalBytes > RENDER_DISK_CAP_BYTES) {
        files.sort((a, b) => a.mtimeMs - b.mtimeMs);
        for (const item of files) {
          if (totalBytes <= RENDER_DISK_CAP_BYTES) break;
          try {
            fs.unlinkSync(item.full);
            totalBytes -= item.size;
          } catch (_) {}
        }
      }
    }
  } catch (error) {
    console.error("Media cleanup error:", error.message || error);
  }
}

cleanupOldMedia();
setInterval(cleanupOldMedia, 6 * 60 * 60 * 1000);

app.listen(PORT, HOST, () => {
  console.log("--------------------------------");
  console.log(`PrivateCloud backend running (${SERVER_ROLE})`);
  console.log(`http://${HOST}:${PORT}`);
  console.log(`FastPush + ntfy Queue enabled | Media: ${MEDIA_DIR}`);
  console.log("--------------------------------");
});