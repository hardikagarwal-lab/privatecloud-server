const crypto = require("crypto");
const { rateLimit } = require("express-rate-limit");

const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const FILE_TICKET_MS = 15 * 60 * 1000;

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

function hmacSign(secret, data) {
  return crypto.createHmac("sha256", secret).update(data).digest();
}

function timingSafeMatch(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function createToken() {
  const payload = Buffer.from(JSON.stringify({
    exp: Date.now() + SESSION_MS
  })).toString("base64url");

  const signature = hmacSign(process.env.SESSION_SECRET, payload).toString("base64url");
  return payload + "." + signature;
}

function verifyToken(token) {
  try {
    if (typeof token !== "string") return false;
    const parts = token.split(".");
    if (parts.length !== 2) return false;

    const expected = hmacSign(process.env.SESSION_SECRET, parts[0]);
    const actual = Buffer.from(parts[1], "base64url");
    if (!timingSafeMatch(actual, expected)) return false;

    const payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    return Number.isFinite(payload.exp) && payload.exp > Date.now();
  } catch (_) {
    return false;
  }
}

function createFileTicket(filename) {
  const payload = Buffer.from(JSON.stringify({
    f: filename,
    exp: Date.now() + FILE_TICKET_MS
  })).toString("base64url");

  const signature = hmacSign(process.env.SESSION_SECRET, "file:" + payload).toString("base64url");
  return { ticket: payload + "." + signature, expiresIn: FILE_TICKET_MS };
}

function verifyFileTicket(ticket, expectedFilename) {
  try {
    if (typeof ticket !== "string" || !expectedFilename) return false;
    const parts = ticket.split(".");
    if (parts.length !== 2) return false;

    const expected = hmacSign(process.env.SESSION_SECRET, "file:" + parts[0]);
    const actual = Buffer.from(parts[1], "base64url");
    if (!timingSafeMatch(actual, expected)) return false;

    const payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    return payload.f === expectedFilename && Number.isFinite(payload.exp) && payload.exp > Date.now();
  } catch (_) {
    return false;
  }
}

function verifyTunnelSecret(supplied) {
  const expected = process.env.TUNNEL_REGISTER_SECRET || "";
  if (!expected || typeof supplied !== "string" || !supplied) return false;
  return timingSafeMatch(Buffer.from(supplied, "utf8"), Buffer.from(expected, "utf8"));
}

function createLoginHandler(getExtraPayload) {
  return async function login(req, res) {
    try {
      const pin = req.body?.pin;

      if (typeof pin !== "string" || !/^\d{6}$/.test(pin)) {
        return res.status(401).json({ error: "Invalid PIN" });
      }

      const salt = Buffer.from(process.env.PIN_SALT, "hex");
      const stored = Buffer.from(process.env.PIN_HASH, "hex");
      const supplied = crypto.scryptSync(pin, salt, 64);

      if (!timingSafeMatch(stored, supplied)) {
        return res.status(401).json({ error: "Invalid PIN" });
      }

      let extra = {};
      if (typeof getExtraPayload === "function") {
        try { extra = (await getExtraPayload()) || {}; } catch (_) {}
      }

      return res.json({
        token: createToken(),
        expiresIn: SESSION_MS,
        ...extra
      });
    } catch (_) {
      console.error("Login verification failed.");
      return res.status(500).json({ error: "Login unavailable" });
    }
  };
}

function extractBearer(req) {
  const header = req.headers.authorization || "";
  return header.startsWith("Bearer ") ? header.slice(7).trim() : "";
}

function authenticate(req, res, next) {
  const token = extractBearer(req);
  if (!token || !verifyToken(token)) {
    return res.status(401).json({ error: "Authentication required" });
  }
  next();
}

function authenticateFileRequest(req, res, next) {
  const token = extractBearer(req);
  if (token && verifyToken(token)) return next();

  const ticket = typeof req.query.ticket === "string" ? req.query.ticket : "";
  if (ticket && verifyFileTicket(ticket, req.params.filename)) return next();

  return res.status(401).json({ error: "Authentication required" });
}

module.exports = {
  loginLimiter,
  createLoginHandler,
  authenticate,
  authenticateFileRequest,
  createFileTicket,
  verifyTunnelSecret
};