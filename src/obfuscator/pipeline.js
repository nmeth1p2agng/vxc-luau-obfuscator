
import { tokenize } from "../lexer.js";
import { parse } from "../parser.js";
import { compile } from "../compiler.js";
import { encodeProgram } from "./encoder.js";

export function obfuscate(source) {
  if (typeof source !== "string" || !source.trim()) {
    throw new Error("Empty source code");
  }

  const tokens = tokenize(source);
  const ast = parse(tokens);
  const ir = compile(ast);

  const encoded = encodeProgram(ir);

  return {
    engine: "VXC",
    version: "4.0.0",
    format: encoded.format,
    tokenCount: tokens.length - 1,
    instructionCount: ir.instructions.length,
    output: encoded
  };
}
