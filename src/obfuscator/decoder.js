import crypto from "node:crypto";
import zlib from "node:zlib";

const REVERSE_MAP = Object.freeze({
  37: 1,
  12: 2,
  91: 3,
  23: 4,
  64: 5,
  18: 6,
  82: 7,
  45: 8,
  56: 9,
  31: 10,
  73: 11,
  29: 12,
  84: 13,
  67: 14
});

export function decodeProgram(encoded) {
  if (
    !encoded ||
    encoded.format !== "VXC-PACK-1" ||
    typeof encoded.data !== "string" ||
    typeof encoded.checksum !== "string"
  ) {
    throw new Error("Invalid VXC package");
  }

  if (encoded.data.length > 2_000_000) {
    throw new Error("Package too large");
  }

  const compressed = Buffer.from(
    encoded.data,
    "base64url"
  );

  if (compressed.toString("base64url") !== encoded.data) {
    throw new Error("Invalid package encoding");
  }

  const checksum = crypto
    .createHash("sha256")
    .update(compressed)
    .digest("hex");

  if (
    !/^[a-f0-9]{64}$/i.test(encoded.checksum) ||
    checksum !== encoded.checksum
  ) {
    throw new Error("Package integrity check failed");
  }

  const json = zlib.inflateRawSync(compressed, {
    maxOutputLength: 5_000_000
  }).toString("utf8");

  const payload = JSON.parse(json);

  if (
    payload.version !== "VXC-4" ||
    !Array.isArray(payload.constants) ||
    !Array.isArray(payload.instructions)
  ) {
    throw new Error("Invalid VXC payload");
  }

  const instructions = payload.instructions.map(item => {
    const op = REVERSE_MAP[item.op];

    if (
      op === undefined ||
      !Array.isArray(item.args)
    ) {
      throw new Error("Invalid encoded instruction");
    }

    return {
      op,
      args: item.args
    };
  });

  return {
    format: "VXC-IR-1",
    constants: payload.constants,
    instructions
  };
}
