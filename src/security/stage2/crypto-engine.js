import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync
} from "node:crypto";

/*
 * VXC DUAL-LAYER PACKAGE CRYPTO ENGINE
 * File: src/security/stage2/crypto-engine.js
 *
 * Layer 1: AES-256-GCM encryption with an independently derived key.
 * Layer 2: AES-256-GCM encryption with a second salt and key.
 *
 * Server-side only. Keep VXC_PACKAGE_SECRET in the server environment.
 * This protects serialized VXC packages at rest/in transit between trusted
 * server components. It does NOT make client-delivered Luau source
 * impossible to decode or modify.
 */

const ALGORITHM = "aes-256-gcm";
const LAYERS = 2;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const TAG_BYTES = 16;
const MAX_PLAINTEXT_BYTES = 5_000_000;
const SCRYPT_OPTIONS = {
  N: 16384,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024
};

function getSecret(secret) {
  const value = secret ?? process.env.VXC_PACKAGE_SECRET;

  if (typeof value !== "string" || Buffer.byteLength(value, "utf8") < 32) {
    throw new Error(
      "VXC_PACKAGE_SECRET must contain at least 32 UTF-8 bytes."
    );
  }

  return value;
}

function deriveKey(secret, salt) {
  return scryptSync(
    getSecret(secret),
    salt,
    KEY_BYTES,
    SCRYPT_OPTIONS
  );
}

function encryptOne(plaintext, secret, aad) {
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const key = deriveKey(secret, salt);

  try {
    const cipher = createCipheriv(
      ALGORITHM,
      key,
      iv,
      { authTagLength: TAG_BYTES }
    );

    cipher.setAAD(Buffer.from(aad, "utf8"));

    const ciphertext = Buffer.concat([
      cipher.update(plaintext),
      cipher.final()
    ]);

    return {
      algorithm: ALGORITHM,
      kdf: "scrypt",
      salt: salt.toString("base64url"),
      iv: iv.toString("base64url"),
      tag: cipher.getAuthTag().toString("base64url"),
      ciphertext: ciphertext.toString("base64url")
    };
  } finally {
    key.fill(0);
  }
}

function decodeField(value, expectedLength, name) {
  if (
    typeof value !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(value)
  ) {
    throw new Error(`Invalid encrypted package field: ${name}.`);
  }

  const decoded = Buffer.from(value, "base64url");

  if (
    decoded.toString("base64url") !== value ||
    (expectedLength !== null && decoded.length !== expectedLength)
  ) {
    throw new Error(`Invalid encrypted package field length: ${name}.`);
  }

  return decoded;
}

function decryptOne(envelope, secret, aad) {
  if (
    !envelope ||
    envelope.algorithm !== ALGORITHM ||
    envelope.kdf !== "scrypt"
  ) {
    throw new Error("Unsupported encrypted envelope.");
  }

  const salt = decodeField(envelope.salt, SALT_BYTES, "salt");
  const iv = decodeField(envelope.iv, IV_BYTES, "iv");
  const tag = decodeField(envelope.tag, TAG_BYTES, "tag");
  const ciphertext = decodeField(envelope.ciphertext, null, "ciphertext");

  if (ciphertext.length > MAX_PLAINTEXT_BYTES + 4096) {
    throw new Error("Encrypted package exceeds size limit.");
  }

  const key = deriveKey(secret, salt);

  try {
    const decipher = createDecipheriv(
      ALGORITHM,
      key,
      iv,
      { authTagLength: TAG_BYTES }
    );

    decipher.setAAD(Buffer.from(aad, "utf8"));
    decipher.setAuthTag(tag);

    return Buffer.concat([
      decipher.update(ciphertext),
      decipher.final()
    ]);
  } catch {
    throw new Error(
      "VXC package authentication failed: secret, data, or layer is invalid."
    );
  } finally {
    key.fill(0);
  }
}

/**
 * Encrypt bytes in two independent authenticated-encryption layers.
 * The returned envelope is JSON-serializable and compatible with
 * src/security/stage2/secure-package.js and package-validator.js.
 */
export function encryptBytes(
  plaintext,
  { secret, aad = "VXC-STAGE2" } = {}
) {
  if (!Buffer.isBuffer(plaintext)) {
    throw new TypeError("plaintext must be a Buffer.");
  }

  if (plaintext.length === 0) {
    throw new Error("Plaintext cannot be empty.");
  }

  if (plaintext.length > MAX_PLAINTEXT_BYTES) {
    throw new Error("Plaintext exceeds size limit.");
  }

  const resolvedSecret = getSecret(secret);

  // Layer 1 encrypts the original package bytes.
  const innerEnvelope = encryptOne(
    plaintext,
    resolvedSecret,
    `${aad}|LAYER-1`
  );

  const innerBytes = Buffer.from(
    JSON.stringify(innerEnvelope),
    "utf8"
  );

  // Layer 2 encrypts the complete Layer 1 envelope.
  const outerEnvelope = encryptOne(
    innerBytes,
    resolvedSecret,
    `${aad}|LAYER-2`
  );

  innerBytes.fill(0);

  return {
    algorithm: ALGORITHM,
    kdf: "scrypt",
    layers: LAYERS,
    salt: outerEnvelope.salt,
    iv: outerEnvelope.iv,
    tag: outerEnvelope.tag,
    ciphertext: outerEnvelope.ciphertext
  };
}

/**
 * Authenticate and decrypt Layer 2 first, then Layer 1.
 * No plaintext is returned unless both authentication tags pass.
 */
export function decryptBytes(
  envelope,
  { secret, aad = "VXC-STAGE2" } = {}
) {
  if (
    !envelope ||
    envelope.algorithm !== ALGORITHM ||
    envelope.kdf !== "scrypt" ||
    envelope.layers !== LAYERS
  ) {
    throw new Error("Unsupported VXC dual-layer envelope.");
  }

  const resolvedSecret = getSecret(secret);

  // Rebuild the outer envelope shape for strict Layer 2 decryption.
  const outerEnvelope = {
    algorithm: envelope.algorithm,
    kdf: envelope.kdf,
    salt: envelope.salt,
    iv: envelope.iv,
    tag: envelope.tag,
    ciphertext: envelope.ciphertext
  };

  const layer1Bytes = decryptOne(
    outerEnvelope,
    resolvedSecret,
    `${aad}|LAYER-2`
  );

  if (layer1Bytes.length > MAX_PLAINTEXT_BYTES + 4096) {
    layer1Bytes.fill(0);
    throw new Error("Intermediate package exceeds size limit.");
  }

  let innerEnvelope;

  try {
    innerEnvelope = JSON.parse(layer1Bytes.toString("utf8"));
  } catch {
    layer1Bytes.fill(0);
    throw new Error("Layer 2 plaintext is not a valid Layer 1 envelope.");
  }

  layer1Bytes.fill(0);

  const plaintext = decryptOne(
    innerEnvelope,
    resolvedSecret,
    `${aad}|LAYER-1`
  );

  if (plaintext.length === 0 || plaintext.length > MAX_PLAINTEXT_BYTES) {
    plaintext.fill(0);
    throw new Error("Recovered package has an invalid size.");
  }

  return plaintext;
}
