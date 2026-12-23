import { inflateRawSync } from "node:zlib";

import { OPCODES } from "../instructions.js";
import { validateProgram } from "../vm/validator.js";
import { verifyPackage } from "./signing.js";

const MAX_OUTPUT_SIZE = 5_000_000;

const VALID_OPCODES = new Set(
  Object.values(OPCODES)
);

// Kompatibilitas paket VXC 5.0.0.
const LEGACY_REVERSE_OPCODE_MAP = Object.freeze({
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

function restoreLegacyInstructions(instructions) {
  if (!Array.isArray(instructions)) {
    throw new Error("Invalid instruction array.");
  }

  return instructions.map((instruction, index) => {
    if (
      !instruction ||
      typeof instruction !== "object" ||
      Array.isArray(instruction)
    ) {
      throw new Error(
        `Invalid instruction at ${index}.`
      );
    }

    const originalOpcode =
      LEGACY_REVERSE_OPCODE_MAP[instruction.op];

    if (
      originalOpcode === undefined ||
      !Array.isArray(instruction.args)
    ) {
      throw new Error(
        `Invalid encoded instruction at ${index}.`
      );
    }

    return {
      op: originalOpcode,
      args: instruction.args
    };
  });
}

function createReverseOpcodeMap(opcodeMap) {
  if (
    !opcodeMap ||
    typeof opcodeMap !== "object" ||
    Array.isArray(opcodeMap)
  ) {
    throw new Error("Invalid randomized opcode map.");
  }

  const reverseMap = new Map();
  const restoredOpcodes = new Set();

  for (const [
    encodedText,
    originalOpcode
  ] of Object.entries(opcodeMap)) {
    const encodedOpcode = Number(encodedText);

    if (
      !Number.isInteger(encodedOpcode) ||
      encodedOpcode < 32 ||
      encodedOpcode > 255 ||
      !VALID_OPCODES.has(originalOpcode) ||
      reverseMap.has(encodedOpcode) ||
      restoredOpcodes.has(originalOpcode)
    ) {
      throw new Error(
        "Invalid randomized opcode mapping."
      );
    }

    reverseMap.set(
      encodedOpcode,
      originalOpcode
    );

    restoredOpcodes.add(originalOpcode);
  }

  if (
    reverseMap.size !== VALID_OPCODES.size ||
    restoredOpcodes.size !== VALID_OPCODES.size
  ) {
    throw new Error(
      "Incomplete randomized opcode mapping."
    );
  }

  return reverseMap;
}

function restoreV6Instructions(
  instructions,
  opcodeMap
) {
  if (!Array.isArray(instructions)) {
    throw new Error("Invalid instruction array.");
  }

  const reverseMap = createReverseOpcodeMap(
    opcodeMap
  );

  return instructions.map((instruction, index) => {
    if (
      !instruction ||
      typeof instruction !== "object" ||
      Array.isArray(instruction)
    ) {
      throw new Error(
        `Invalid instruction at ${index}.`
      );
    }

    const originalOpcode = reverseMap.get(
      instruction.op
    );

    if (
      originalOpcode === undefined ||
      !Array.isArray(instruction.args)
    ) {
      throw new Error(
        `Invalid encoded instruction at ${index}.`
      );
    }

    return {
      op: originalOpcode,
      args: instruction.args
    };
  });
}

export function decodeProgram(encoded) {
  verifyPackage(encoded);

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

  if (
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    throw new Error("Invalid VXC payload.");
  }

  let instructions;

  if (
    encoded.version === "6.0.0" &&
    payload.version === "VXC-6"
  ) {
    if (!Array.isArray(payload.constants)) {
      throw new Error("Invalid VXC constants.");
    }

    instructions = restoreV6Instructions(
      payload.instructions,
      payload.opcodeMap
    );
  } else if (
    encoded.version === "5.0.0" &&
    payload.version === "VXC-4"
  ) {
    if (!Array.isArray(payload.constants)) {
      throw new Error("Invalid VXC constants.");
    }

    instructions = restoreLegacyInstructions(
      payload.instructions
    );
  } else {
    throw new Error(
      "Package and payload version mismatch."
    );
  }

  const program = {
    format: "VXC-IR-1",
    constants: payload.constants,
    instructions
  };

  validateProgram(program);

  return program;
}
