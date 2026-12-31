
import { OPCODES } from "../instructions.js";

export class Dispatcher {
  constructor(registers, stack, options = {}) {
    this.registers = registers;
    this.stack = stack;
    this.output = [];

    this.maxSteps = options.maxSteps ?? 100000;
    this.builtins = {
      print: (...args) => {
        const line = args.map(String).join("\t");
        this.output.push(line);
        return undefined;
      },

      tostring: value => String(value),

      tonumber: value => {
        const number = Number(value);
        return Number.isNaN(number) ? null : number;
      },

      type: value => {
        if (value === null || value === undefined) return "nil";
        if (typeof value === "number") return "number";
        if (typeof value === "string") return "string";
        if (typeof value === "boolean") return "boolean";
        if (typeof value === "function") return "function";
        return "table";
      }
    };
  }

  binary(operator, a, b) {
    switch (operator) {
      case "+":
        return a + b;
      case "-":
        return a - b;
      case "*":
        return a * b;
      case "/":
        return a / b;
      case "//":
        return Math.floor(a / b);
      case "%":
        return a % b;
      case "^":
        return a ** b;
      case "..":
        return String(a) + String(b);
      case "==":
        return a === b;
      case "~=":
        return a !== b;
      case "<":
        return a < b;
      case ">":
        return a > b;
      case "<=":
        return a <= b;
      case ">=":
        return a >= b;
      case "and":
        return a && b;
      case "or":
        return a || b;
      default:
        throw new Error(`Unsupported operator: ${operator}`);
    }
  }

  unary(operator, value) {
    switch (operator) {
      case "-":
        return -value;
      case "not":
        return !value;
      case "#":
        if (typeof value === "string" || Array.isArray(value)) {
          return value.length;
        }
        throw new TypeError("Invalid length operand");
      default:
        throw new Error(`Unsupported unary operator: ${operator}`);
    }
  }

  execute(instruction, constants, pc) {
    const args = instruction.args;
    const op = instruction.op;

    switch (op) {
      case OPCODES.LOAD_CONST: {
        const value = constants[args[0]];

        this.stack.push(this.decodeConstant(value));
        return pc + 1;
      }

      case OPCODES.LOAD_VAR: {
  const name = args[0];

  if (this.registers.has(name)) {
    this.stack.push(this.registers.get(name));
  } else if (
    Object.prototype.hasOwnProperty.call(this.builtins, name)
  ) {
    this.stack.push(this.builtins[name]);
  } else {
    throw new ReferenceError(
      `Undefined variable: ${name}`
    );
  }

  return pc + 1;
      }

      case OPCODES.STORE_VAR:
        this.registers.set(args[0], this.stack.pop());
        return pc + 1;

      case OPCODES.GET_MEMBER: {
        const object = this.stack.pop();
        if (object === null || object === undefined) {
          throw new TypeError(`Cannot read member '${args[0]}' from nil`);
        }
        this.stack.push(object[args[0]]);
        return pc + 1;
      }

      case OPCODES.GET_INDEX: {
        const key = this.stack.pop();
        const object = this.stack.pop();
        if (object === null || object === undefined) {
          throw new TypeError("Cannot index nil value");
        }
        this.stack.push(object[key]);
        return pc + 1;
      }

      case OPCODES.BINARY: {
        const b = this.stack.pop();
        const a = this.stack.pop();

        this.stack.push(this.binary(args[0], a, b));
        return pc + 1;
      }

      case OPCODES.UNARY:
        this.stack.push(
          this.unary(args[0], this.stack.pop())
        );
        return pc + 1;

      case OPCODES.CALL: {
        const count = args[0];
        const callArgs = [];

        for (let i = 0; i < count; i++) {
          callArgs.unshift(this.stack.pop());
        }

        const fn = this.stack.pop();

        if (typeof fn !== "function") {
          throw new TypeError("Attempted to call a non-function");
        }

        const result = fn(...callArgs);
        this.stack.push(result);
        return pc + 1;
      }

      case OPCODES.POP:
        this.stack.pop();
        return pc + 1;

      case OPCODES.JUMP:
        return args[0];

      case OPCODES.JUMP_IF_FALSE: {
        const condition = this.stack.pop();
        const isTruthy =
  condition !== false &&
  condition !== null &&
  condition !== undefined;

return isTruthy ? pc + 1 : args[0];
      }

      case OPCODES.RETURN: {
        const count = args[0];
        const values = [];

        for (let i = 0; i < count; i++) {
          values.unshift(this.stack.pop());
        }

        return {
          returned: true,
          values
        };
      }

      default:
        throw new Error(`Unknown opcode: ${op}`);
    }
  }

  decodeConstant(value) {
    if (typeof value !== "string") return value;

    if (value === "nil") return null;
    if (value === "true") return true;
    if (value === "false") return false;

    if (/^"(?:\\.|[^"\\])*"$/.test(value)) {
      return JSON.parse(value);
    }

    if (/^'(?:\\.|[^'\\])*'$/.test(value)) {
      return value.slice(1, -1)
        .replace(/\\(['\\])/g, "$1")
        .replace(/\\n/g, "\n")
        .replace(/\\t/g, "\t");
    }

    if (/^0[xX][\da-fA-F]+$/.test(value)) {
      return Number(value);
    }

    if (/^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(value)) {
      return Number(value);
    }

    return value;
  }
}
