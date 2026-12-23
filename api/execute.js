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
    const {
      package: encoded
    } = req.body ?? {};

    if (!encoded) {
      return res.status(400).json({
        success: false,
        error: "Missing package"
      });
    }

    // Validasi versi paket, checksum, opcode, dan IR
    // dilakukan selama proses decoding.
    const program = decodeProgram(encoded);

    const runtime = new VXCRuntime({
      maxSteps: 100_000,
      maxStack: 10_000
    });

    const result = runtime.run(program);

    return res.status(200).json({
      engine: "VXC",
      version: "6.0.0",
      ...result
    });
  } catch (error) {
    console.error("[VXC EXECUTE]", error);

    return res.status(400).json({
      engine: "VXC",
      version: "6.0.0",
      success: false,
      error: error.message
    });
  }
}
