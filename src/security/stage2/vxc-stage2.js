'use strict';

/**
 * VXC STAGE 2 — SINGLE-FILE PACKAGE SECURITY MODULE
 * ------------------------------------------------
 * File: src/security/stage2/vxc-stage2.js
 * Runtime: Node.js 18+ (built-in crypto only; no npm dependency)
 *
 * PURPOSE
 *   Adds authenticated encryption and strict package validation around an
 *   existing VXC payload. This module does NOT compile Luau, execute bytecode,
 *   modify the existing VXC pipeline, or silently change legacy packages.
 *
 * PUBLIC API
 *   protectPackage(payload, options?)
 *   unprotectPackage(packageObject, options?)
 *   inspectPackage(packageObject)
 *   selfTest()
 *
 * SECRET
 *   Set VXC_STAGE2_SECRET in the server environment. Use a randomly generated
 *   secret with at least 32 UTF-8 bytes. Never expose it to browser/client code.
 *
 * INTEGRATION
 *   Import this module only from server-side code. Call protectPackage() after
 *   the existing encoder has produced its payload. Call unprotectPackage()
 *   before passing the recovered payload to the existing decoder/runtime.
 *   Keep the VXC 6 path unchanged until the separate V7 path is tested.
 */

const crypto = require('node:crypto');

const FORMAT = 'VXC-STAGE2-SECURE-PACKAGE';
const VERSION = 1;
const KDF_NAME = 'scrypt';
const CIPHER_NAME = 'aes-256-gcm';
const DEFAULT_MAX_BYTES = 8 * 1024 * 1024;
const MAX_SALT_BYTES = 64;
const MIN_SALT_BYTES = 16;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const SCRYPT_OPTIONS = Object.freeze({ N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
const AAD_PREFIX = Buffer.from('VXC-STAGE2|PACKAGE|V1|', 'utf8');

class VXCStage2Error extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VXCStage2Error';
    this.code = code;
  }
}

function fail(code, message) {
  throw new VXCStage2Error(code, message);
}

function getSecret(options) {
  const secret = options && options.secret !== undefined
    ? options.secret
    : process.env.VXC_STAGE2_SECRET;

  if (typeof secret !== 'string' || Buffer.byteLength(secret, 'utf8') < 32) {
    fail('ERR_VXC_SECRET', 'VXC_STAGE2_SECRET must contain at least 32 UTF-8 bytes.');
  }
  return secret;
}

function getMaxBytes(options) {
  const value = options && options.maxBytes !== undefined
    ? options.maxBytes
    : DEFAULT_MAX_BYTES;
  if (!Number.isSafeInteger(value) || value < 1 || value > 64 * 1024 * 1024) {
    fail('ERR_VXC_LIMIT', 'maxBytes must be an integer between 1 and 67108864.');
  }
  return value;
}

function toPayloadBuffer(payload, maxBytes) {
  let buffer;
  if (Buffer.isBuffer(payload)) {
    buffer = payload;
  } else if (typeof payload === 'string') {
    buffer = Buffer.from(payload, 'utf8');
  } else {
    fail('ERR_VXC_PAYLOAD_TYPE', 'Payload must be a Buffer or UTF-8 string.');
  }
  if (buffer.length === 0) fail('ERR_VXC_EMPTY_PAYLOAD', 'Payload cannot be empty.');
  if (buffer.length > maxBytes) fail('ERR_VXC_PAYLOAD_TOO_LARGE', 'Payload exceeds the configured size limit.');
  return buffer;
}

function decodeBase64Url(value, field, min, max) {
  if (typeof value !== 'string' || value.length === 0 || !/^[A-Za-z0-9_-]+$/.test(value)) {
    fail('ERR_VXC_PACKAGE_FIELD', `Invalid ${field} encoding.`);
  }
  const result = Buffer.from(value, 'base64url');
  if (result.length < min || result.length > max || result.toString('base64url') !== value) {
    fail('ERR_VXC_PACKAGE_FIELD', `Invalid ${field} length or encoding.`);
  }
  return result;
}

function deriveKey(secret, salt) {
  try {
    return crypto.scryptSync(secret, salt, KEY_BYTES, SCRYPT_OPTIONS);
  } catch (error) {
    fail('ERR_VXC_KDF', 'Unable to derive package key.');
  }
}

function makeAAD(version) {
  return Buffer.concat([AAD_PREFIX, Buffer.from(String(version), 'ascii')]);
}

function validateEnvelope(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('ERR_VXC_PACKAGE', 'Package must be a plain object.');
  }
  if (value.format !== FORMAT) fail('ERR_VXC_FORMAT', 'Unsupported VXC Stage 2 package format.');
  if (value.version !== VERSION) fail('ERR_VXC_VERSION', 'Unsupported VXC Stage 2 package version.');
  if (value.kdf !== KDF_NAME || value.cipher !== CIPHER_NAME) {
    fail('ERR_VXC_ALGORITHM', 'Package uses an unsupported cryptographic algorithm.');
  }
  if (value.kdfParams !== 'scrypt-16384-8-1') {
    fail('ERR_VXC_KDF_PARAMS', 'Unsupported key-derivation parameters.');
  }
  decodeBase64Url(value.salt, 'salt', MIN_SALT_BYTES, MAX_SALT_BYTES);
  decodeBase64Url(value.nonce, 'nonce', NONCE_BYTES, NONCE_BYTES);
  decodeBase64Url(value.tag, 'tag', TAG_BYTES, TAG_BYTES);
  const ciphertext = decodeBase64Url(value.ciphertext, 'ciphertext', 1, 64 * 1024 * 1024);
  return { salt: Buffer.from(value.salt, 'base64url'), nonce: Buffer.from(value.nonce, 'base64url'), tag: Buffer.from(value.tag, 'base64url'), ciphertext };
}

/** Encrypt and authenticate a payload. Returns a JSON-serializable envelope. */
function protectPackage(payload, options = {}) {
  const secret = getSecret(options);
  const maxBytes = getMaxBytes(options);
  const input = toPayloadBuffer(payload, maxBytes);
  const salt = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(NONCE_BYTES);
  const key = deriveKey(secret, salt);

  try {
    const cipher = crypto.createCipheriv(CIPHER_NAME, key, nonce, { authTagLength: TAG_BYTES });
    cipher.setAAD(makeAAD(VERSION));
    const ciphertext = Buffer.concat([cipher.update(input), cipher.final()]);
    const tag = cipher.getAuthTag();

    return Object.freeze({
      format: FORMAT,
      version: VERSION,
      kdf: KDF_NAME,
      kdfParams: 'scrypt-16384-8-1',
      cipher: CIPHER_NAME,
      encoding: 'base64url',
      salt: salt.toString('base64url'),
      nonce: nonce.toString('base64url'),
      tag: tag.toString('base64url'),
      ciphertext: ciphertext.toString('base64url'),
      payloadBytes: input.length
    });
  } finally {
    key.fill(0);
  }
}

/** Decrypt only after strict envelope validation and GCM authentication. */
function unprotectPackage(packageObject, options = {}) {
  const secret = getSecret(options);
  const maxBytes = getMaxBytes(options);
  const parts = validateEnvelope(packageObject);
  if (parts.ciphertext.length > maxBytes) {
    fail('ERR_VXC_PAYLOAD_TOO_LARGE', 'Encrypted payload exceeds the configured size limit.');
  }

  const key = deriveKey(secret, parts.salt);
  try {
    const decipher = crypto.createDecipheriv(CIPHER_NAME, key, parts.nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(makeAAD(VERSION));
    decipher.setAuthTag(parts.tag);
    let plaintext;
    try {
      plaintext = Buffer.concat([decipher.update(parts.ciphertext), decipher.final()]);
    } catch (error) {
      fail('ERR_VXC_AUTH_FAILED', 'Package authentication failed: secret is wrong or package was modified.');
    }
    if (plaintext.length === 0 || plaintext.length > maxBytes) {
      plaintext.fill(0);
      fail('ERR_VXC_PAYLOAD_SIZE', 'Recovered payload has an invalid size.');
    }
    if (Number.isSafeInteger(packageObject.payloadBytes) && packageObject.payloadBytes !== plaintext.length) {
      plaintext.fill(0);
      fail('ERR_VXC_LENGTH_MISMATCH', 'Recovered payload length does not match the package metadata.');
    }
    return plaintext;
  } finally {
    key.fill(0);
  }
}

/** Return safe package metadata without decrypting its contents. */
function inspectPackage(packageObject) {
  const parts = validateEnvelope(packageObject);
  return Object.freeze({
    validStructure: true,
    format: FORMAT,
    version: VERSION,
    cipher: CIPHER_NAME,
    kdf: KDF_NAME,
    ciphertextBytes: parts.ciphertext.length,
    declaredPayloadBytes: Number.isSafeInteger(packageObject.payloadBytes) ? packageObject.payloadBytes : null
  });
}

/** Small local test; does not access project files or change application state. */
function selfTest() {
  const secret = crypto.randomBytes(48).toString('base64url');
  const source = Buffer.from('local VXC Stage 2 integrity test', 'utf8');
  const envelope = protectPackage(source, { secret });
  const recovered = unprotectPackage(envelope, { secret });
  const roundTrip = recovered.equals(source);
  recovered.fill(0);
  if (!roundTrip) fail('ERR_VXC_SELF_TEST', 'Round-trip test failed.');

  const altered = { ...envelope, ciphertext: envelope.ciphertext.slice(0, -1) + (envelope.ciphertext.endsWith('A') ? 'B' : 'A') };
  let tamperRejected = false;
  try { unprotectPackage(altered, { secret }); } catch (error) { tamperRejected = error.code === 'ERR_VXC_AUTH_FAILED' || error.code === 'ERR_VXC_PACKAGE_FIELD'; }
  if (!tamperRejected) fail('ERR_VXC_SELF_TEST', 'Tamper-detection test failed.');

  let wrongSecretRejected = false;
  try { unprotectPackage(envelope, { secret: crypto.randomBytes(48).toString('base64url') }); }
  catch (error) { wrongSecretRejected = error.code === 'ERR_VXC_AUTH_FAILED'; }
  if (!wrongSecretRejected) fail('ERR_VXC_SELF_TEST', 'Wrong-secret test failed.');

  return Object.freeze({ success: true, tests: { roundTrip: 'PASS', tamperDetection: 'PASS', wrongSecret: 'PASS' } });
}

module.exports = Object.freeze({
  FORMAT,
  VERSION,
  VXCStage2Error,
  protectPackage,
  unprotectPackage,
  inspectPackage,
  selfTest
});
