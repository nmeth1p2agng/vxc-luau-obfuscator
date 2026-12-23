import crypto from "node:crypto";

export function createHash(content) {
  return crypto
    .createHash("sha256")
    .update(content)
    .digest("hex");
}
