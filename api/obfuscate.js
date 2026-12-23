
import { obfuscate } from "../src/obfuscator/pipeline.js";

export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Method not allowed"
    });
  }

  try {
    const { code } = req.body ?? {};

    if (typeof code !== "string" || !code.trim()) {
      return res.status(400).json({
        success: false,
        error: "Empty source code"
      });
    }

    if (Buffer.byteLength(code, "utf8") > 100000) {
      return res.status(413).json({
        success: false,
        error: "Source code too large"
      });
    }

    const result = obfuscate(code);

    return res.status(200).json({
      success: true,
      ...result
    });
  } catch (error) {
    console.error("[VXC OBFUSCATE]", error);

    return res.status(500).json({
      success: false,
      error: "Obfuscation failed",
      detail: error.message
    });
  }
}
