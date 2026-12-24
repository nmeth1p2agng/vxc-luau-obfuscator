import {
  createHmac,
  randomUUID,
  timingSafeEqual
} from "node:crypto";

const TICKET_TTL_SECONDS = 5 * 60;
const MAX_TICKET_LENGTH = 4096;

function getSecret() {
  const secret = process.env.VXC_AUTH_SECRET;
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) {
    throw new Error("VXC_AUTH_SECRET must be configured with at least 32 UTF-8 bytes.");
  }
  return secret;
}

function sign(payloadPart, secret = getSecret()) {
  return createHmac("sha256", secret)
    .update(payloadPart, "utf8")
    .digest("base64url");
}

export function createOnlineTicket({ now = Date.now() } = {}) {
  if (!Number.isFinite(now)) throw new TypeError("Invalid ticket clock.");
  const issuedAt = Math.floor(now / 1000);
  const payload = {
    v: 1,
    packageId: randomUUID(),
    iat: issuedAt,
    exp: issuedAt + TICKET_TTL_SECONDS
  };
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const ticket = `${encoded}.${sign(encoded)}`;
  return {
    ticket,
    packageId: payload.packageId,
    issuedAt: payload.iat,
    expiresAt: payload.exp
  };
}

export function verifyOnlineTicket(ticket, { now = Date.now() } = {}) {
  if (typeof ticket !== "string" || ticket.length < 20 || ticket.length > MAX_TICKET_LENGTH) {
    return { valid: false, reason: "malformed" };
  }
  const parts = ticket.split(".");
  if (parts.length !== 2 || !/^[A-Za-z0-9_-]+$/.test(parts[0]) || !/^[A-Za-z0-9_-]+$/.test(parts[1])) {
    return { valid: false, reason: "malformed" };
  }
  let supplied;
  try {
    supplied = Buffer.from(parts[1], "base64url");
    const expected = Buffer.from(sign(parts[0]), "base64url");
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
      return { valid: false, reason: "signature" };
    }
    const payloadBytes = Buffer.from(parts[0], "base64url");
    if (payloadBytes.toString("base64url") !== parts[0]) return { valid: false, reason: "malformed" };
    const payload = JSON.parse(payloadBytes.toString("utf8"));
    const current = Math.floor(now / 1000);
    if (!payload || payload.v !== 1 || typeof payload.packageId !== "string" ||
        !Number.isInteger(payload.iat) || !Number.isInteger(payload.exp) ||
        payload.exp <= current || payload.iat > current + 30 ||
        payload.exp - payload.iat !== TICKET_TTL_SECONDS) {
      return { valid: false, reason: "expired-or-invalid" };
    }
    return { valid: true, packageId: payload.packageId, expiresAt: payload.exp };
  } catch {
    return { valid: false, reason: "verification-error" };
  }
}

export function getAuthorizationUrl() {
  const configured = process.env.VXC_AUTHORIZATION_URL;
  if (configured) {
    const url = new URL(configured);
    if (url.protocol !== "https:" && url.hostname !== "localhost") {
      throw new Error("VXC_AUTHORIZATION_URL must use HTTPS.");
    }
    return url.toString();
  }
  const host = process.env.VERCEL_URL;
  if (!host) throw new Error("Set VXC_AUTHORIZATION_URL or VERCEL_URL.");
  return `https://${host}/api/authorize`;
}
