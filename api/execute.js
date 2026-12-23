
import { VXCRuntime } from "../src/vm/runtime.js";
import { decodeProgram } from "../src/obfuscator/decoder.js";

export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Method not allowed"
    });
  }

  try {
    const { package: encoded } = req.body ?? {};

    const program = decodeProgram(encoded);

    const runtime = new VXCRuntime({
      maxSteps: 100000,
      maxStack: 10000
    });

    const result = runtime.run(program);

    return res.status(200).json({
      engine: "VXC",
      version: "4.0.0",
      ...result
    });

  } catch (error) {
    return res.status(400).json({
      success: false,
      error: error.message
    });
  }
}
