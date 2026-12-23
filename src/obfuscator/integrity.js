import crypto from "node:crypto";

export function createIntegrityHash(data) {
  return crypto
    .createHash("sha256")
    .update(data)
    .digest("hex");
}

export function verifyIntegrity(data, expectedHash) {
  if (
    typeof data !== "string" ||
    typeof expectedHash !== "string" ||
    !/^[a-f0-9]{64}$/i.test(expectedHash)
  ) {
    return false;
  }

  const actual = createIntegrityHash(data);

  return crypto.timingSafeEqual(
    Buffer.from(actual, "hex"),
    Buffer.from(expectedHash, "hex")
  );
}
