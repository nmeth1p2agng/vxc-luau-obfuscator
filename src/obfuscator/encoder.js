import { randomInt } from "node:crypto";
import { deflateRawSync } from "node:zlib";

import { OPCODES } from "../instructions.js";
import { validateProgram } from "../vm/validator.js";
import { createPackage } from "./signing.js";

const PACKAGE_FORMAT = "VXC-PACK-1";

function createRandomOpcodeMap() {
  const available = Array.from(
    { length: 224 },
    (_, index) => index + 32
  );

  const opcodeMap = {};
  const opcodeForOriginal = new Map();

  const originalOpcodes = Object.values(OPCODES);

  for (const originalOpcode of originalOpcodes) {
    const selectedIndex = randomInt(available.length);

    const encodedOpcode = available.splice(
      selectedIndex,
      1
    )[0];

    opcodeMap[String(encodedOpcode)] = originalOpcode;

    opcodeForOriginal.set(
      originalOpcode,
      encodedOpcode
    );
  }

  return {
    opcodeMap,
    opcodeForOriginal
  };
}

function shuffleConstants(constants) {
  const order = Array.from(
    { length: constants.length },
    (_, index) => index
  );

  for (let index = order.length - 1; index > 0; index--) {
    const swapIndex = randomInt(index + 1);

    [
      order[index],
      order[swapIndex]
    ] = [
      order[swapIndex],
      order[index]
    ];
  }

  const shuffledConstants = order.map(
    originalIndex => constants[originalIndex]
  );

  const oldToNewIndex = new Array(constants.length);

  order.forEach((originalIndex, newIndex) => {
    oldToNewIndex[originalIndex] = newIndex;
  });

  return {
    shuffledConstants,
    oldToNewIndex
  };
}

function encodeInstructions(
  instructions,
  opcodeForOriginal,
  oldToNewIndex
) {
  return instructions.map((instruction, index) => {
    const encodedOpcode = opcodeForOriginal.get(
      instruction.op
    );

    if (encodedOpcode === undefined) {
      throw new Error(
        `Unknown opcode at instruction ${index}.`
      );
    }

    const args = instruction.args.slice();

    if (instruction.op === OPCODES.LOAD_CONST) {
      args[0] = oldToNewIndex[args[0]];
    }

    return {
      op: encodedOpcode,
      args
    };
  });
}

export function encodeProgram(program) {
  validateProgram(program);

  const {
    opcodeMap,
    opcodeForOriginal
  } = createRandomOpcodeMap();

  const {
    shuffledConstants,
    oldToNewIndex
  } = shuffleConstants(program.constants);

  const payload = {
    version: "VXC-6",

    opcodeMap,

    constants: shuffledConstants,

    instructions: encodeInstructions(
      program.instructions,
      opcodeForOriginal,
      oldToNewIndex
    )
  };

  const compressed = deflateRawSync(
    Buffer.from(
      JSON.stringify(payload),
      "utf8"
    )
  );

  return createPackage({
    format: PACKAGE_FORMAT,
    data: compressed.toString("base64url")
  });
}
