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

// Static stack-flow validation prevents malformed bytecode from reaching the
// dispatcher with too few operands and detects inconsistent stack states at
// control-flow joins. This is validation, not a security boundary by itself.
const MAX_STACK_DEPTH = 10_000;

function stackEffect(instruction) {
  const { op, args } = instruction;
  switch (op) {
    case OPCODES.LOAD_CONST:
    case OPCODES.LOAD_VAR:
      return { required: 0, delta: 1, terminal: false };
    case OPCODES.STORE_VAR:
    case OPCODES.POP:
      return { required: 1, delta: -1, terminal: false };
    case OPCODES.BINARY:
    case OPCODES.GET_INDEX:
      return { required: 2, delta: -1, terminal: false };
    case OPCODES.UNARY:
    case OPCODES.GET_MEMBER:
      return { required: 1, delta: 0, terminal: false };
    case OPCODES.CALL:
      return { required: args[0] + 1, delta: -args[0], terminal: false };
    case OPCODES.JUMP:
      return { required: 0, delta: 0, terminal: false };
    case OPCODES.JUMP_IF_FALSE:
      return { required: 1, delta: -1, terminal: false };
    case OPCODES.RETURN:
      return { required: args[0], delta: -args[0], terminal: true };
    default:
      // SET_MEMBER and SET_INDEX are reserved but not executable yet.
      throw new Error(`Unsupported VM opcode: ${op}`);
  }
}

function validateStackFlow(instructions) {
  if (instructions.length === 0) return true;

  const depths = new Map([[0, 0]]);
  const pending = [0];

  while (pending.length) {
    const pc = pending.pop();
    if (pc === instructions.length) continue;

    const depth = depths.get(pc);
    const instruction = instructions[pc];
    const effect = stackEffect(instruction);

    if (depth < effect.required) {
      throw new Error(`VM stack underflow at instruction ${pc}.`);
    }

    const nextDepth = depth + effect.delta;
    if (nextDepth < 0 || nextDepth > MAX_STACK_DEPTH) {
      throw new Error(`VM stack depth out of range at instruction ${pc}.`);
    }

    if (effect.terminal) continue;

    const successors = instruction.op === OPCODES.JUMP
      ? [instruction.args[0]]
      : instruction.op === OPCODES.JUMP_IF_FALSE
        ? [pc + 1, instruction.args[0]]
        : [pc + 1];

    for (const successor of successors) {
      if (successor === instructions.length) continue;
      if (depths.has(successor)) {
        if (depths.get(successor) !== nextDepth) {
          throw new Error(`Inconsistent VM stack depth at instruction ${successor}.`);
        }
      } else {
        depths.set(successor, nextDepth);
        pending.push(successor);
      }
    }
  }

  return true;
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

  validateStackFlow(instructions);
  return true;
}
