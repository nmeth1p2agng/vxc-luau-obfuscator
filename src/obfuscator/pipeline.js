import { tokenize } from "../lexer.js";
import { parse } from "../parser.js";
import { compile } from "../compiler.js";
import { encodeProgram } from "./encoder.js";

export function obfuscate(source) {
  if (
    typeof source !== "string" ||
    !source.trim()
  ) {
    throw new Error("Empty source code");
  }

  if (
    Buffer.byteLength(source, "utf8") > 100_000
  ) {
    throw new Error("Source code too large");
  }

  const tokens = tokenize(source);
  const ast = parse(tokens);
  const ir = compile(ast);

  const encoded = encodeProgram(ir);

  return {
    engine: "VXC",
    version: "6.0.0",
    protection: "VXC-ADV-6",
    format: encoded.format,
    tokenCount: tokens.length - 1,
    instructionCount: ir.instructions.length,
    output: encoded
  };
}
