import {
  createHash,
  createHmac,
  timingSafeEqual
} from "node:crypto";

export const VXC_PACKAGE_VERSION = "6.0.0";
export const VXC_PACKAGE_FORMAT = "VXC-PACK-1";

const SUPPORTED_PACKAGE_VERSIONS = new Set([
  "5.0.0",
  VXC_PACKAGE_VERSION
]);

const MAX_DATA_LENGTH = 1_500_000;
const AUTH_ALGORITHM = "HMAC-SHA-256";
const AUTH_DOMAIN = "VXC-PACK-1|PACKAGE-AUTH|";

function calculateChecksum(data) {
  return createHash("sha256")
    .update(data, "utf8")
    .digest("hex");
}

function isHmacRequired() {
  // Production package signing fails closed. Development keeps the legacy
  // unsigned path unless explicitly switched to strict mode.
  return process.env.VXC_REQUIRE_PACKAGE_HMAC === "1" ||
    process.env.NODE_ENV === "production" ||
    process.env.VERCEL_ENV === "production";
}

function getAuthSecret() {
  const secret = process.env.VXC_PACKAGE_AUTH_SECRET;
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) {
    if (isHmacRequired()) {
      throw new Error(
        "VXC_PACKAGE_AUTH_SECRET must contain at least 32 UTF-8 bytes when package HMAC is required."
      );
    }
    return null;
  }
  return secret;
}

function calculateAuthTag(format, version, data, secret) {
  return createHmac("sha256", secret)
    .update(`${AUTH_DOMAIN}${format}|${version}|${data}`, "utf8")
    .digest("hex");
}

function validateData(data) {
  if (typeof data !== "string" || data.length === 0) {
    throw new Error("Invalid package data.");
  }

  if (data.length > MAX_DATA_LENGTH) {
    throw new Error("Package data exceeds size limit.");
  }

  if (!/^[A-Za-z0-9_-]+$/.test(data)) {
    throw new Error("Invalid package encoding.");
  }
}

export function createPackage({ format, data }) {
  if (format !== VXC_PACKAGE_FORMAT) {
    throw new Error("Unsupported package format.");
  }

  validateData(data);

  const version = VXC_PACKAGE_VERSION;
  const pkg = {
    format,
    version,
    checksum: calculateChecksum(data),
    data
  };

  // HMAC is generated only on trusted Node.js/server environments. The key
  // is never embedded in the package or exported Luau source.
  const secret = getAuthSecret();
  if (secret) {
    pkg.auth = {
      algorithm: AUTH_ALGORITHM,
      tag: calculateAuthTag(format, version, data, secret)
    };
  }

  return pkg;
}

export function verifyPackage(pkg) {
  if (!pkg || typeof pkg !== "object" || Array.isArray(pkg)) {
    throw new Error("Invalid package structure.");
  }

  const {
    format,
    version,
    checksum,
    data,
    auth
  } = pkg;

  if (format !== VXC_PACKAGE_FORMAT) {
    throw new Error("Unsupported package format.");
  }

  if (!SUPPORTED_PACKAGE_VERSIONS.has(version)) {
    throw new Error("Unsupported package version.");
  }

  validateData(data);

  if (
    typeof checksum !== "string" ||
    !/^[a-f0-9]{64}$/.test(checksum)
  ) {
    throw new Error("Invalid package checksum.");
  }

  const expectedBytes = Buffer.from(checksum, "hex");
  const actualBytes = Buffer.from(calculateChecksum(data), "hex");

  if (
    expectedBytes.length !== actualBytes.length ||
    !timingSafeEqual(expectedBytes, actualBytes)
  ) {
    throw new Error("Package checksum mismatch.");
  }

  const requireHmac = isHmacRequired();
  if (!auth) {
    if (requireHmac) {
      throw new Error("Package HMAC is required but missing.");
    }
    return pkg; // Backward-compatible legacy package path.
  }

  if (
    !auth ||
    typeof auth !== "object" ||
    Array.isArray(auth) ||
    auth.algorithm !== AUTH_ALGORITHM ||
    typeof auth.tag !== "string" ||
    !/^[a-f0-9]{64}$/.test(auth.tag)
  ) {
    throw new Error("Invalid package authentication metadata.");
  }

  const secret = getAuthSecret();
  if (!secret) {
    throw new Error("Package is authenticated but VXC_PACKAGE_AUTH_SECRET is unavailable.");
  }

  const expectedTag = Buffer.from(
    calculateAuthTag(format, version, data, secret),
    "hex"
  );
  const actualTag = Buffer.from(auth.tag, "hex");

  if (
    expectedTag.length !== actualTag.length ||
    !timingSafeEqual(expectedTag, actualTag)
  ) {
    throw new Error("Package authentication failed.");
  }

  return pkg;
}
