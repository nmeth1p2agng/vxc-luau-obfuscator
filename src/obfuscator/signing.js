
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify
} from "node:crypto";

export const VXC_PACKAGE_VERSION = "5.0.0";
export const VXC_PACKAGE_FORMAT = "VXC-PACK-1";

const SIGNATURE_ALGORITHM = "Ed25519";
const MAX_DATA_LENGTH = 1_500_000;

function getEnvironmentKey(name) {
  const value = process.env[name];

  if (!value) {
    throw new Error(`Missing server configuration: ${name}`);
  }

  const pem = Buffer.from(value, "base64").toString("utf8").trim();

  if (!pem.includes("-----BEGIN")) {
    throw new Error(`Invalid key configuration: ${name}`);
  }

  return pem;
}

function calculateChecksum(data) {
  return createHash("sha256")
    .update(data, "utf8")
    .digest("hex");
}

function createSigningPayload({
  format,
  version,
  signatureAlgorithm,
  checksum,
  data
}) {
  return Buffer.from(
    [
      format,
      version,
      signatureAlgorithm,
      checksum,
      data
    ].join("\n"),
    "utf8"
  );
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

/**
 * Creates a signed VXC package.
 * Requires VXC_SIGNING_PRIVATE_KEY_B64.
 */
export function createSignedPackage({ format, data }) {
  if (format !== VXC_PACKAGE_FORMAT) {
    throw new Error("Unsupported package format.");
  }

  validateData(data);

  const version = VXC_PACKAGE_VERSION;
  const signatureAlgorithm = SIGNATURE_ALGORITHM;
  const checksum = calculateChecksum(data);

  const payload = createSigningPayload({
    format,
    version,
    signatureAlgorithm,
    checksum,
    data
  });

  const privateKey = createPrivateKey(
    getEnvironmentKey("VXC_SIGNING_PRIVATE_KEY_B64")
  );

  const signature = cryptoSign(
    null,
    payload,
    privateKey
  ).toString("base64url");

  return {
    format,
    version,
    signatureAlgorithm,
    checksum,
    data,
    signature
  };
}

/**
 * Verifies a signed VXC package.
 * Requires VXC_SIGNING_PUBLIC_KEY_B64.
 */
export function verifySignedPackage(pkg) {
  if (!pkg || typeof pkg !== "object" || Array.isArray(pkg)) {
    throw new Error("Invalid package structure.");
  }

  const {
    format,
    version,
    signatureAlgorithm,
    checksum,
    data,
    signature
  } = pkg;

  if (format !== VXC_PACKAGE_FORMAT) {
    throw new Error("Unsupported package format.");
  }

  if (version !== VXC_PACKAGE_VERSION) {
    throw new Error("Unsupported package version.");
  }

  if (signatureAlgorithm !== SIGNATURE_ALGORITHM) {
    throw new Error("Unsupported signature algorithm.");
  }

  validateData(data);

  if (
    typeof checksum !== "string" ||
    !/^[a-f0-9]{64}$/.test(checksum)
  ) {
    throw new Error("Invalid package checksum.");
  }

  if (
    typeof signature !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(signature)
  ) {
    throw new Error("Invalid package signature.");
  }

  const signatureBytes = Buffer.from(signature, "base64url");

  if (signatureBytes.length !== 64) {
    throw new Error("Invalid signature length.");
  }

  const payload = createSigningPayload({
    format,
    version,
    signatureAlgorithm,
    checksum,
    data
  });

  const publicKey = createPublicKey(
    getEnvironmentKey("VXC_SIGNING_PUBLIC_KEY_B64")
  );

  const valid = cryptoVerify(
    null,
    payload,
    publicKey,
    signatureBytes
  );

  if (!valid) {
    throw new Error("Package signature verification failed.");
  }

  if (calculateChecksum(data) !== checksum) {
    throw new Error("Package checksum mismatch.");
  }

  return pkg;
}
