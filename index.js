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
const BUCKET = process.env.SUPABASE_BUCKET || "privatecloud-media";
const ROOT = path.join(__dirname, "..");

const NTFY_PUSH_URL = (process.env.NTFY_PUSH_URL || "").trim();

function forwardToNtfyApp(packet) {
  if (!NTFY_PUSH_URL) return;
  if (packet.topic !== "hardik_invite_992" && packet.topic !== "hardik_sync_992") return;
  const msg = String(packet.message || "");
  if (msg.startsWith("WIPE||")) return;

  let body = process.env.NTFY_DISCREET === "1" ? "New update" : msg;
  if (!body && packet.attachment) {
    const t = String(packet.attachment.type || "").toLowerCase();
    if (t.startsWith("image/")) body = "New photo";
    else if (t.startsWith("video/")) body = "New video";
    else if (t.startsWith("audio/")) body = "New voice note";
    else body = "New attachment";
  }
  if (!body) return;

  fetch(NTFY_PUSH_URL, {
    method: "POST",
    headers: {
      "Title": packet.topic === "hardik_sync_992" ? "PrivateCloud Alert" : "PrivateCloud",
      "Priority": packet.topic === "hardik_sync_992" ? "3" : "4"
    },
    body: body.slice(0, 500)
  }).catch(() => {});
}


const MAX_UPLOAD_BYTES = 50 * 1024 * 1024; // 50 MB (Supabase Free Storage single-file limit)
const RETENTION_SEC = 7 * 24 * 60 * 60;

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

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SECRET_KEY,
  { auth: { persistSession: false, autoRefreshToken: false } }
);

const extraOrigins = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map(s => s.trim())
  .filter(Boolean);

function isAllowedOrigin(origin) {
  if (!origin) return true;
  if (extraOrigins.includes(origin)) return true;
  if (origin === "https://sites.google.com") return true;
  if (/^https:\/\/[a-z0-9-]+\.googleusercontent\.com$/i.test(origin)) return true;
  if (/^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/i.test(origin)) return true;
  if (/^https:\/\/[a-z0-9-]+\.onrender\.com$/i.test(origin)) return true;
  if (/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin)) return true;
  return false;
}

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

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 360,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many requests. Please try again shortly." }
});

const clients = new Set();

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

// Serve frontend if present in parent folder
app.get("/", (req, res) => {
  const f = path.join(ROOT, "frontend.html");
  if (fs.existsSync(f)) return res.sendFile(f);
  return res.json({ status: "online", service: "PrivateCloud", role: SERVER_ROLE });
});

// Real health check verifying shared database connectivity
app.get("/health", async (req, res) => {
  try {
    const { error } = await supabase
      .from("app_state")
      .select("key")
      .limit(1);

    if (error) {
      return res.status(503).json({
        status: "degraded",
        service: "PrivateCloud",
        role: SERVER_ROLE,
        db: "error"
      });
    }

    return res.json({
      status: "online",
      service: "PrivateCloud",
      role: SERVER_ROLE,
      db: "ok",
      media: "enabled",
      retention: "7 days",
      maxUploadMB: Math.round(MAX_UPLOAD_BYTES / (1024 * 1024))
    });
  } catch (_) {
    return res.status(503).json({
      status: "degraded",
      service: "PrivateCloud",
      role: SERVER_ROLE,
      db: "unreachable"
    });
  }
});

// PIN login (returns latest registered primary PC URL along with 30-day session token)
app.post(
  "/login",
  loginLimiter,
  express.json({ limit: "1kb" }),
  createLoginHandler(async () => {
    const info = await getRegisteredPrimary();
    return { primaryUrl: info.primaryUrl, role: SERVER_ROLE };
  })
);

// Server-to-server endpoint for PC tunnel startup script to register its latest Quick Tunnel URL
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

// Serve uploaded media with Bearer token OR short-lived filename-scoped ticket (supports Range streaming)
app.get("/file/:filename", authenticateFileRequest, async (req, res) => {
  try {
    const filename = req.params.filename;
    if (!/^[a-f0-9-]{36}(\.[a-z0-9]{1,12})?$/i.test(filename)) {
      return res.status(400).send("Invalid filename");
    }

    const { data: record, error: dbErr } = await supabase
      .from("messages")
      .select("attachment")
      .eq("attachment->>url", "/file/" + filename)
      .limit(1)
      .maybeSingle();

    if (dbErr || !record || !record.attachment) {
      return res.status(404).send("File not found or expired");
    }

    const { data: signed, error: signErr } = await supabase.storage
      .from(BUCKET)
      .createSignedUrl(filename, 120);

    if (signErr || !signed || !signed.signedUrl) {
      return res.status(404).send("File not found or expired");
    }

    const fwdHeaders = {};
    if (req.headers.range) fwdHeaders.Range = req.headers.range;

    const upstream = await fetch(signed.signedUrl, { headers: fwdHeaders });
    if (!upstream.ok && upstream.status !== 206) {
      return res.status(upstream.status === 404 ? 404 : 502).send("Unable to load file");
    }

    const att = typeof record.attachment === "string"
      ? JSON.parse(record.attachment)
      : record.attachment;

    const contentType = att.type || upstream.headers.get("content-type") || "application/octet-stream";
    const safeName = String(att.name || filename).replace(/[^\w.\- ()]/g, "_");

    res.status(upstream.status);
    res.setHeader("Content-Type", contentType);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "private, max-age=3600");
    res.setHeader(
      "Content-Disposition",
      req.query.dl === "1" ? `attachment; filename="${safeName}"` : "inline"
    );

    for (const h of ["content-length", "content-range", "accept-ranges"]) {
      const val = upstream.headers.get(h);
      if (val) res.setHeader(h, val);
    }
    if (!res.getHeader("accept-ranges")) res.setHeader("Accept-Ranges", "bytes");

    if (!upstream.body) return res.end();
    const nodeStream = Readable.fromWeb(upstream.body);
    req.on("close", () => { try { nodeStream.destroy(); } catch (_) {} });
    nodeStream.on("error", () => { try { res.end(); } catch (_) {} });
    nodeStream.pipe(res);
  } catch (error) {
    console.error("Media serving error:", error.message || error);
    if (!res.headersSent) res.status(500).send("Unable to serve media");
  }
});

// Require valid Bearer token for all routes below
app.use(authenticate);

// Authenticated cluster discovery endpoint
app.get("/cluster/primary", async (req, res) => {
  try {
    const info = await getRegisteredPrimary();
    return res.json({ ...info, role: SERVER_ROLE });
  } catch (_) {
    return res.status(500).json({ error: "Unable to read primary URL" });
  }
});

// Issue a 15-minute filename-scoped ticket for inline <video> playback & Save links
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
      error: `File exceeds maximum upload limit (${Math.round(MAX_UPLOAD_BYTES / (1024 * 1024))} MB)`
    });
  }
  return next(err);
});

// Publish a message or upload a media file (with idempotency key deduplication)
app.post("/:topic", async (req, res) => {
  try {
    const topic = req.params.topic;
    if (!isValidTopic(topic)) {
      return res.status(400).json({ error: "Invalid or unauthorized topic" });
    }

    const rawIdem = String(req.get("x-idempotency-key") || "").trim();
    const idempotencyKey = /^[A-Za-z0-9._:-]{8,128}$/.test(rawIdem) ? rawIdem : null;

    if (idempotencyKey) {
      const { data: existing } = await supabase
        .from("messages")
        .select("id, time, topic, message, attachment")
        .eq("idempotency_key", idempotencyKey)
        .maybeSingle();

      if (existing) {
        return res.json(rowToPacket(existing));
      }
    }

    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    const time = Math.floor(Date.now() / 1000);
    const id = crypto.randomUUID();

    let message = "";
    let attachment = null;
    let storedName = null;

    if (req.query.filename && body.length > 0) {
      const originalName = path.basename(String(req.query.filename))
        .replace(/[^\w.\- ()]/g, "_")
        .slice(0, 120);

      const extension = path.extname(originalName)
        .toLowerCase()
        .replace(/[^a-z0-9.]/g, "")
        .slice(0, 12);

      storedName = crypto.randomUUID() + extension;
      const contentType = req.get("content-type") || "application/octet-stream";

      const { error: uploadErr } = await supabase.storage
        .from(BUCKET)
        .upload(storedName, body, { contentType, upsert: false });

      if (uploadErr) {
        console.error("Storage upload error:", uploadErr.message || uploadErr);
        return res.status(502).json({ error: "Unable to upload media to shared storage" });
      }

      attachment = {
        name: originalName || storedName,
        type: contentType,
        url: "/file/" + storedName
      };
    } else {
      message = body.toString("utf8");
    }

    const { data: inserted, error: insErr } = await supabase
      .from("messages")
      .insert({
        id,
        idempotency_key: idempotencyKey,
        topic,
        message,
        time,
        attachment
      })
      .select("id, time, topic, message, attachment")
      .single();

    if (insErr) {
      if (storedName) {
        supabase.storage.from(BUCKET).remove([storedName]).catch(() => {});
      }
      if (insErr.code === "23505" && idempotencyKey) {
        const { data: existing } = await supabase
          .from("messages")
          .select("id, time, topic, message, attachment")
          .eq("idempotency_key", idempotencyKey)
          .maybeSingle();
        if (existing) return res.json(rowToPacket(existing));
      }
      throw insErr;
    }

    const packet = rowToPacket(inserted);
    res.json(packet);
    broadcast(packet);
    forwardToNtfyApp(packet);
  } catch (error) {
    console.error("Message upload error:", error.message || error);
    res.status(500).json({ error: "Unable to save message" });
  }
});

// Read messages for one or more topics (NDJSON format preserved)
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

    const { data: rows, error } = await supabase
      .from("messages")
      .select("id, time, topic, message, attachment")
      .in("topic", topics)
      .gte("time", sinceTime)
      .order("seq", { ascending: true })
      .limit(2000);

    if (error) throw error;

    const output = (rows || []).map(rowToPacket);
    res.type("text/plain").send(output.map(item => JSON.stringify(item)).join("\n"));
  } catch (error) {
    console.error("History error:", error.message || error);
    res.status(500).send("Unable to retrieve messages");
  }
});

// Live SSE stream (preserved for compatibility)
app.get("/:topics/sse", (req, res) => {
  const topics = req.params.topics.split(",");
  if (!areValidTopics(topics)) {
    return res.status(400).send("Invalid or unauthorized topic");
  }

  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no"
  });

  const client = { res, topics };
  clients.add(client);
  res.write(": connected\n\n");

  req.on("close", () => {
    clients.delete(client);
  });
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

    if (error || !expired || !expired.length) return;

    const filesToDelete = [];
    const idsToClear = [];

    for (const row of expired) {
      const att = typeof row.attachment === "string"
        ? JSON.parse(row.attachment)
        : row.attachment;
      if (att && att.url && att.url.startsWith("/file/")) {
        filesToDelete.push(att.url.slice(6));
        idsToClear.push(row.id);
      }
    }

    if (filesToDelete.length) {
      await supabase.storage.from(BUCKET).remove(filesToDelete);
      await supabase.from("messages").update({ attachment: null }).in("id", idsToClear);
      console.log(`Cleaned up ${filesToDelete.length} expired media file(s).`);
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
  console.log("Storage: Shared Supabase PostgreSQL + Private Bucket");
  console.log("--------------------------------");
});