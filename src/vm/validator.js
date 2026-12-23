import { OPCODES } from "../instructions.js";

const VALID_OPS = new Set(
  Object.values(OPCODES)
);

const MAX_INSTRUCTIONS = 100_000;
const MAX_CONSTANTS = 50_000;
const MAX_ARGS = 8;
const MAX_STRING_LENGTH = 100_000;

function isSafePrimitive(value) {
  if (value === null) return true;

  if (typeof value === "string") {
    return value.length <= MAX_STRING_LENGTH;
  }

  if (typeof value === "boolean") {
    return true;
  }

  if (typeof value === "number") {
    return Number.isFinite(value);
  }

  return false;
}

function requireArity(args, expected, index) {
  if (args.length !== expected) {
    throw new Error(
      `Invalid argument count at instruction ${index}.`
    );
  }
}

function requireString(value, index, label) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > MAX_STRING_LENGTH
  ) {
    throw new Error(
      `Invalid ${label} at instruction ${index}.`
    );
  }
}

function requireCount(value, index, label) {
  if (
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > MAX_INSTRUCTIONS
  ) {
    throw new Error(
      `Invalid ${label} at instruction ${index}.`
    );
  }
}

function requireJump(value, instructionCount, index) {
  if (
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > instructionCount
  ) {
    throw new Error(
      `Invalid jump target at instruction ${index}.`
    );
  }
}

export function validateProgram(program) {
  if (
    !program ||
    typeof program !== "object" ||
    Array.isArray(program) ||
    program.format !== "VXC-IR-1" ||
    !Array.isArray(program.constants) ||
    !Array.isArray(program.instructions)
  ) {
    throw new Error("Invalid VXC program format.");
  }

  const {
    constants,
    instructions
  } = program;

  if (instructions.length > MAX_INSTRUCTIONS) {
    throw new Error("Instruction limit exceeded.");
  }

  if (constants.length > MAX_CONSTANTS) {
    throw new Error("Constant limit exceeded.");
  }

  for (const [index, constant] of constants.entries()) {
    if (!isSafePrimitive(constant)) {
      throw new Error(
        `Invalid constant at index ${index}.`
      );
    }
  }

  for (const [index, instruction] of instructions.entries()) {
    if (
      !instruction ||
      typeof instruction !== "object" ||
      Array.isArray(instruction) ||
      !VALID_OPS.has(instruction.op) ||
      !Array.isArray(instruction.args) ||
      instruction.args.length > MAX_ARGS
    ) {
      throw new Error(
        `Invalid instruction at ${index}.`
      );
    }

    for (const arg of instruction.args) {
      if (!isSafePrimitive(arg)) {
        throw new Error(
          `Invalid instruction argument at ${index}.`
        );
      }
    }

    const [firstArg] = instruction.args;

    switch (instruction.op) {
      case OPCODES.LOAD_CONST:
        requireArity(instruction.args, 1, index);

        if (
          !Number.isSafeInteger(firstArg) ||
          firstArg < 0 ||
          firstArg >= constants.length
        ) {
          throw new Error(
            `Invalid constant reference at instruction ${index}.`
          );
        }
        break;

      case OPCODES.LOAD_VAR:
      case OPCODES.STORE_VAR:
        requireArity(instruction.args, 1, index);

        requireString(
          firstArg,
          index,
          "variable name"
        );
        break;

      case OPCODES.BINARY:
      case OPCODES.UNARY:
        requireArity(instruction.args, 1, index);

        requireString(
          firstArg,
          index,
          "operator"
        );
        break;

      case OPCODES.GET_MEMBER:
        requireArity(instruction.args, 1, index);

        requireString(
          firstArg,
          index,
          "member name"
        );
        break;

      case OPCODES.GET_INDEX:
      case OPCODES.POP:
        requireArity(instruction.args, 0, index);
        break;

      case OPCODES.CALL:
      case OPCODES.RETURN:
        requireArity(instruction.args, 1, index);

        requireCount(
          firstArg,
          index,
          "value count"
        );
        break;

      case OPCODES.JUMP:
      case OPCODES.JUMP_IF_FALSE:
        requireArity(instruction.args, 1, index);

        requireJump(
          firstArg,
          instructions.length,
          index
        );
        break;

      case OPCODES.SET_MEMBER:
      case OPCODES.SET_INDEX:
        // Opcode cadangan: bentuk argumen tetap divalidasi.
        break;

      default:
        throw new Error(
          `Unsupported opcode at instruction ${index}.`
        );
    }
  }

  return true;
}
