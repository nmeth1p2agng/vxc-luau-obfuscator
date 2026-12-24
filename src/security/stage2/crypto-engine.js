import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync
} from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const TAG_BYTES = 16;
const MAX_PLAINTEXT_BYTES = 5_000_000;

function getSecret(secret) {
  const value = secret ?? process.env.VXC_PACKAGE_SECRET;
  if (typeof value !== 'string' || value.length < 32) {
    throw new Error('VXC_PACKAGE_SECRET must contain at least 32 characters.');
  }
  return value;
}

function deriveKey(secret, salt) {
  return scryptSync(getSecret(secret), salt, KEY_BYTES);
}

export function encryptBytes(plaintext, { secret, aad = 'VXC-STAGE2' } = {}) {
  if (!Buffer.isBuffer(plaintext)) throw new TypeError('plaintext must be a Buffer.');
  if (plaintext.length > MAX_PLAINTEXT_BYTES) throw new Error('Plaintext exceeds size limit.');
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const key = deriveKey(secret, salt);
  const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    algorithm: ALGORITHM,
    kdf: 'scrypt',
    salt: salt.toString('base64url'),
    iv: iv.toString('base64url'),
    tag: cipher.getAuthTag().toString('base64url'),
    ciphertext: ciphertext.toString('base64url')
  };
}

export function decryptBytes(envelope, { secret, aad = 'VXC-STAGE2' } = {}) {
  if (!envelope || envelope.algorithm !== ALGORITHM || envelope.kdf !== 'scrypt') {
    throw new Error('Unsupported encrypted envelope.');
  }
  const salt = Buffer.from(envelope.salt ?? '', 'base64url');
  const iv = Buffer.from(envelope.iv ?? '', 'base64url');
  const tag = Buffer.from(envelope.tag ?? '', 'base64url');
  const ciphertext = Buffer.from(envelope.ciphertext ?? '', 'base64url');
  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new Error('Invalid encrypted envelope parameters.');
  }
  if (ciphertext.length > MAX_PLAINTEXT_BYTES) throw new Error('Ciphertext exceeds size limit.');
  const decipher = createDecipheriv(ALGORITHM, deriveKey(secret, salt), iv, { authTagLength: TAG_BYTES });
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
