const MAX_ENVELOPE_CHARS = 7_000_000;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

export function validateStage2Envelope(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Invalid Stage 2 envelope.');
  }
  if (value.format !== 'VXC-SECURE-2' || value.version !== '2.0.0') {
    throw new Error('Unsupported Stage 2 package version.');
  }
  const data = value.envelope;
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('Missing encrypted envelope.');
  }
  for (const field of ['salt', 'iv', 'tag', 'ciphertext']) {
    if (typeof data[field] !== 'string' || !BASE64URL.test(data[field])) {
      throw new Error(`Invalid encrypted field: ${field}.`);
    }
    if (data[field].length > MAX_ENVELOPE_CHARS) throw new Error('Encrypted package exceeds size limit.');
  }
  if (data.algorithm !== 'aes-256-gcm' || data.kdf !== 'scrypt') {
    throw new Error('Unsupported encryption parameters.');
  }
  return value;
}
