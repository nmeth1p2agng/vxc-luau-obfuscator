import { createHash, timingSafeEqual } from 'node:crypto';

export function sha256Hex(input) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return createHash('sha256').update(data).digest('hex');
}

export function verifySha256(input, expectedHex) {
  if (typeof expectedHex !== 'string' || !/^[a-f0-9]{64}$/i.test(expectedHex)) return false;
  const actual = Buffer.from(sha256Hex(input), 'hex');
  const expected = Buffer.from(expectedHex, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
