
import crypto from "node:crypto";
import zlib from "node:zlib";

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

function encodeInstructions(instructions) {
  return instructions.map(instruction => {
    const encodedOpcode = OPCODE_MAP[instruction.op];

    if (encodedOpcode === undefined) {
      throw new Error("Unsupported VXC opcode");
    }

    return {
      op: encodedOpcode,
      args: instruction.args
    };
  });
}

export function encodeProgram(program) {
  if (
    !program ||
    program.format !== "VXC-IR-1" ||
    !Array.isArray(program.instructions)
  ) {
    throw new Error("Invalid IR program");
  }

  const payload = {
    version: "VXC-4",
    constants: program.constants,
    instructions: encodeInstructions(
      program.instructions
    )
  };

  const json = JSON.stringify(payload);

  const compressed = zlib.deflateRawSync(
    Buffer.from(json, "utf8")
  );

  const checksum = crypto
    .createHash("sha256")
    .update(compressed)
    .digest("hex");

  return {
    format: "VXC-PACK-1",
    checksum,
    data: compressed.toString("base64url")
  };
}
