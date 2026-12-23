import { tokenize } from "../src/lexer.js";
import { parse } from "../src/parser.js";
import { transform } from "../src/transformer.js";

export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  try {
    const { code } = req.body ?? {};

    if (typeof code !== "string" || !code.trim()) {
      return res.status(400).json({
        error: "Invalid Luau source"
      });
    }

    if (code.length > 100000) {
      return res.status(413).json({
        error: "Source code too large"
      });
    }

    const tokens = tokenize(code);
    const ast = parse(tokens);
    const output = transform(ast);

    return res.status(200).json({
      success: true,
      engine: "VXC",
      version: "1.0.0",
      output
    });

  } catch (error) {
    return res.status(400).json({
      success: false,
      error: error.message
    });
  }
}
