
import { deflateRawSync } from "node:zlib";
import { createSignedPackage } from "./signing.js";

const OPCODE_MAP = Object.freeze({
  1: 37,
  2: 12,
  3: 91,
  4: 23,
  5: 64,
  6: 18,
  7: 82,
  8: 45,
  9: 56,
  10: 31,
  11: 73,
  12: 29,
  13: 84,
  14: 67
});

function mapInstructions(instructions) {
  if (!Array.isArray(instructions)) {
    throw new Error("Invalid instructions.");
  }

  return instructions.map((instruction) => {
    const mappedOpcode = OPCODE_MAP[instruction.op];

    if (mappedOpcode === undefined) {
      throw new Error(`Unknown opcode: ${instruction.op}`);
    }

    return {
      op: mappedOpcode,
      args: instruction.args ?? []
    };
  });
}

export function encodeProgram(program) {
  if (!program || program.format !== "VXC-IR-1") {
    throw new Error("Invalid VXC IR program.");
  }

  if (!Array.isArray(program.constants)) {
    throw new Error("Invalid constants.");
  }

  const payload = {
    version: "VXC-4",
    constants: program.constants,
    instructions: mapInstructions(program.instructions)
  };

  const json = JSON.stringify(payload);

  const compressed = deflateRawSync(
    Buffer.from(json, "utf8")
  );

  const data = compressed.toString("base64url");

  return createSignedPackage({
    format: "VXC-PACK-1",
    data
  });
}
