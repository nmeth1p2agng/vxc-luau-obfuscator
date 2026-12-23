
import { tokenize } from "../src/lexer.js";
import { parse } from "../src/parser.js";
import { compile } from "../src/compiler.js";

export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Method not allowed"
    });
  }

  try {
    const { code } = req.body ?? {};

    if (
      typeof code !== "string" ||
      !code.trim()
    ) {
      return res.status(400).json({
        success: false,
        error: "Empty source code"
      });
    }

    if (code.length > 100000) {
      return res.status(413).json({
        success: false,
        error: "Maximum source size exceeded"
      });
    }

    const tokens = tokenize(code);
    const ast = parse(tokens);
    const output = compile(ast);

    return res.status(200).json({
      success: true,
      engine: "VXC",
      stage: 2,
      format: output.format,
      tokenCount: tokens.length - 1,
      instructionCount: output.instructions.length,
      output
    });

  } catch (error) {
    return res.status(400).json({
      success: false,
      error: error.message
    });
  }
}
