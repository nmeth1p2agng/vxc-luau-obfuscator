import { encryptBytes, decryptBytes } from './crypto-engine.js';
import { validateStage2Envelope } from './package-validator.js';

const AAD = 'VXC-SECURE-2';
const MAX_JSON_BYTES = 5_000_000;

export function sealJson(value, options = {}) {
  const json = Buffer.from(JSON.stringify(value), 'utf8');
  if (json.length > MAX_JSON_BYTES) throw new Error('Package exceeds size limit.');
  return {
    format: 'VXC-SECURE-2',
    version: '2.0.0',
    envelope: encryptBytes(json, { ...options, aad: AAD })
  };
}

export function openJson(packageValue, options = {}) {
  validateStage2Envelope(packageValue);
  const plaintext = decryptBytes(packageValue.envelope, { ...options, aad: AAD });
  if (plaintext.length > MAX_JSON_BYTES) throw new Error('Decrypted package exceeds size limit.');
  try {
    return JSON.parse(plaintext.toString('utf8'));
  } catch {
    throw new Error('Decrypted package is not valid JSON.');
  }
}
