import test from "node:test";
import assert from "node:assert/strict";
import { OPCODES } from "../src/instructions.js";
import { Registers } from "../src/vm/registers.js";
import { Stack } from "../src/vm/stack.js";
import { Dispatcher } from "../src/vm/dispatcher.js";
import { validateProgram } from "../src/vm/validator.js";
import { VXCRuntime } from "../src/vm/runtime.js";
import { tokenize } from "../src/lexer.js";
import { parse } from "../src/parser.js";
import { compile } from "../src/compiler.js";

const program = instructions => ({
  format: "VXC-IR-1",
  constants: [],
  instructions
});

test("Stage 3: VM supports GET_MEMBER and GET_INDEX dispatch", () => {
  const registers = new Registers();
  registers.set("item", { value: 17, nested: ["a", "b"] });
  const stack = new Stack();
  const dispatcher = new Dispatcher(registers, stack);

  stack.push(registers.get("item"));
  assert.equal(dispatcher.execute({ op: OPCODES.GET_MEMBER, args: ["value"] }, [], 0), 1);
  assert.equal(stack.pop(), 17);

  stack.push(registers.get("item"));
  stack.push("nested");
  dispatcher.execute({ op: OPCODES.GET_INDEX, args: [] }, [], 1);
  // Indexing the resulting array is intentionally a second GET_INDEX operation.
  const array = stack.pop();
  stack.push(array);
  stack.push(1);
  dispatcher.execute({ op: OPCODES.GET_INDEX, args: [] }, [], 2);
  assert.equal(stack.pop(), "b");
});

test("Stage 3: VM rejects member and index access on nil", () => {
  const registers = new Registers();
  const stack = new Stack();
  const dispatcher = new Dispatcher(registers, stack);

  stack.push(null);
  assert.throws(
    () => dispatcher.execute({ op: OPCODES.GET_MEMBER, args: ["x"] }, [], 0),
    /Cannot read member 'x' from nil/
  );

  stack.push(undefined);
  stack.push("x");
  assert.throws(
    () => dispatcher.execute({ op: OPCODES.GET_INDEX, args: [] }, [], 0),
    /Cannot index nil value/
  );
});

test("Stage 3: validator rejects statically detectable stack underflow", () => {
  assert.throws(
    () => validateProgram(program([{ op: OPCODES.POP, args: [] }])),
    /VM stack underflow/
  );
});

test("Stage 3: validator rejects inconsistent stack depth at a branch join", () => {
  const instructions = [
    { op: OPCODES.LOAD_CONST, args: [0] },
    { op: OPCODES.JUMP_IF_FALSE, args: [4] },
    { op: OPCODES.LOAD_CONST, args: [1] },
    { op: OPCODES.JUMP, args: [5] },
    { op: OPCODES.JUMP, args: [5] },
    { op: OPCODES.RETURN, args: [0] }
  ];
  assert.throws(
    () => validateProgram({ format: "VXC-IR-1", constants: [true, 1], instructions }),
    /Inconsistent VM stack depth/
  );
});

test("Stage 3: valid arithmetic program still executes with bounded VM", () => {
  const result = new VXCRuntime().run({
    format: "VXC-IR-1",
    constants: ["19", "23"],
    instructions: [
      { op: OPCODES.LOAD_CONST, args: [0] },
      { op: OPCODES.LOAD_CONST, args: [1] },
      { op: OPCODES.BINARY, args: ["+"] },
      { op: OPCODES.RETURN, args: [1] }
    ]
  });
  assert.equal(result.success, true);
  assert.deepEqual(result.returned, [42]);
  assert.equal(result.executedInstructions, 4);
});

test("Stage 3: compiler-generated branch and loop programs pass stack-flow validation", () => {
  const sources = [
    "if true then local x=1 else local x=2 end\nreturn 3",
    "local x=0\nwhile x < 3 do x=x+1 end\nreturn x"
  ];
  for (const source of sources) {
    const ir = compile(parse(tokenize(source)));
    assert.equal(validateProgram(ir), true);
    assert.equal(new VXCRuntime().run(ir).success, true);
  }
});
