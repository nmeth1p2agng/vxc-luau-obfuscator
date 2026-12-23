
import { exportLuau } from "../src/obfuscator/luau-exporter.js";

export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      engine: "VXC",
      error: "Method not allowed"
    });
  }

  try {
    const body = req.body ?? {};
    const { code, options = {} } = body;

    if (typeof code !== "string" || !code.trim()) {
      return res.status(400).json({
        success: false,
        engine: "VXC",
        version: "7.1.0",
        error: "Empty Luau source"
      });
    }

    if (
      !options ||
      typeof options !== "object" ||
      Array.isArray(options)
    ) {
      return res.status(400).json({
        success: false,
        engine: "VXC",
        version: "7.1.0",
        error: "Invalid options object"
      });
    }

    const result = exportLuau(code, options);

    return res.status(200).json({
      success: true,
      engine: "VXC",
      ...result
    });

  } catch (error) {
    console.error("[VXC LUAU EXPORT 7.1]", error);

    return res.status(400).json({
      success: false,
      engine: "VXC",
      version: "7.1.0",
      error: error.message
    });
  }
}
