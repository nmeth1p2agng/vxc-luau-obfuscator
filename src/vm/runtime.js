import { Registers } from "./registers.js";
import { Stack } from "./stack.js";
import { Dispatcher } from "./dispatcher.js";
import { validateProgram } from "./validator.js";

const HARD_MAX_STEPS = 100_000;
const HARD_MAX_STACK = 10_000;

function boundedLimit(value, fallback, maximum) {
  if (!Number.isSafeInteger(value)) {
    return fallback;
  }

  return Math.min(
    Math.max(value, 1),
    maximum
  );
}

export class VXCRuntime {
  constructor(options = {}) {
    this.options = {
      maxSteps: boundedLimit(
        options.maxSteps,
        HARD_MAX_STEPS,
        HARD_MAX_STEPS
      ),

      maxStack: boundedLimit(
        options.maxStack,
        HARD_MAX_STACK,
        HARD_MAX_STACK
      )
    };
  }

  run(program) {
    validateProgram(program);

    const registers = new Registers();

    const stack = new Stack(
      this.options.maxStack
    );

    const dispatcher = new Dispatcher(
      registers,
      stack,
      this.options
    );

    let pc = 0;
    let steps = 0;

    while (pc < program.instructions.length) {
      if (++steps > this.options.maxSteps) {
        throw new Error(
          "Execution step limit exceeded."
        );
      }

      const instruction = program.instructions[pc];

      const result = dispatcher.execute(
        instruction,
        program.constants,
        pc
      );

      if (result && result.returned === true) {
        return {
          success: true,
          returned: result.values,
          output: dispatcher.output,
          executedInstructions: steps
        };
      }

      if (!Number.isSafeInteger(result)) {
        throw new Error(
          "Invalid execution pointer."
        );
      }

      if (
        result < 0 ||
        result > program.instructions.length
      ) {
        throw new Error(
          "Execution pointer out of range."
        );
      }

      pc = result;
    }

    return {
      success: true,
      returned: [],
      output: dispatcher.output,
      executedInstructions: steps
    };
  }
}
