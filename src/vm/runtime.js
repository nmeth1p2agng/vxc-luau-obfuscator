
import { Registers } from "./registers.js";
import { Stack } from "./stack.js";
import { Dispatcher } from "./dispatcher.js";
import { validateProgram } from "./validator.js";

export class VXCRuntime {
  constructor(options = {}) {
    this.options = {
      maxSteps: options.maxSteps ?? 100000,
      maxStack: options.maxStack ?? 10000
    };
  }

  run(program) {
    validateProgram(program);

    const registers = new Registers();
    const stack = new Stack(this.options.maxStack);

    const dispatcher = new Dispatcher(
      registers,
      stack,
      this.options
    );

    let pc = 0;
    let steps = 0;

    while (pc < program.instructions.length) {
      if (++steps > this.options.maxSteps) {
        throw new Error("Execution step limit exceeded");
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

      if (!Number.isInteger(result)) {
        throw new Error("Invalid execution pointer");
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
