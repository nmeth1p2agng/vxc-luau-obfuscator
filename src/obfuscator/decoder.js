
import { inflateRawSync } from "node:zlib";
import { verifySignedPackage } from "./signing.js";

const REVERSE_OPCODE_MAP = Object.freeze({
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

const MAX_OUTPUT_SIZE = 5_000_000;

function restoreInstructions(instructions) {
  if (!Array.isArray(instructions)) {
    throw new Error("Invalid instruction array.");
  }

  return instructions.map((instruction) => {
    if (!instruction || typeof instruction !== "object") {
      throw new Error("Invalid instruction.");
    }

    const originalOpcode = REVERSE_OPCODE_MAP[instruction.op];

    if (originalOpcode === undefined) {
      throw new Error(
        `Unknown encoded opcode: ${instruction.op}`
      );
    }

    if (!Array.isArray(instruction.args)) {
      throw new Error("Invalid instruction arguments.");
    }

    return {
      op: originalOpcode,
      args: instruction.args
    };
  });
}

export function decodeProgram(encoded) {
  // Verify package authenticity before decompression.
  verifySignedPackage(encoded);

  const compressed = Buffer.from(
    encoded.data,
    "base64url"
  );

  const raw = inflateRawSync(compressed, {
    maxOutputLength: MAX_OUTPUT_SIZE
  });

  const payload = JSON.parse(
    raw.toString("utf8")
  );

  if (!payload || payload.version !== "VXC-4") {
    throw new Error("Invalid VXC payload version.");
  }

  if (!Array.isArray(payload.constants)) {
    throw new Error("Invalid VXC constants.");
  }

  const instructions = restoreInstructions(
    payload.instructions
  );

  return {
    format: "VXC-IR-1",
    constants: payload.constants,
    instructions
  };
}
