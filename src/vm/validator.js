
import { OPCODES } from "../instructions.js";

const VALID_OPS = new Set(Object.values(OPCODES));

export function validateProgram(program) {
  if (
    !program ||
    program.format !== "VXC-IR-1" ||
    !Array.isArray(program.constants) ||
    !Array.isArray(program.instructions)
  ) {
    throw new Error("Invalid VXC program format");
  }

  const { constants, instructions } = program;

  if (instructions.length > 100000) {
    throw new Error("Instruction limit exceeded");
  }

  if (constants.length > 50000) {
    throw new Error("Constant limit exceeded");
  }

  for (const [index, instruction] of instructions.entries()) {
    if (
      !instruction ||
      !VALID_OPS.has(instruction.op) ||
      !Array.isArray(instruction.args)
    ) {
      throw new Error(`Invalid instruction at ${index}`);
    }

    if (instruction.op === OPCODES.LOAD_CONST) {
      const constantIndex = instruction.args[0];

      if (
        !Number.isInteger(constantIndex) ||
        constantIndex < 0 ||
        constantIndex >= constants.length
      ) {
        throw new Error(`Invalid constant at ${index}`);
      }
    }

    if (
      instruction.op === OPCODES.JUMP ||
      instruction.op === OPCODES.JUMP_IF_FALSE
    ) {
      const target = instruction.args[0];

      if (
        !Number.isInteger(target) ||
        target < 0 ||
        target > instructions.length
      ) {
        throw new Error(`Invalid jump at ${index}`);
      }
    }
  }

  return true;
}
