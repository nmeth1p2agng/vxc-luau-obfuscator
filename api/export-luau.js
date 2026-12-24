import { exportLuau } from "../src/obfuscator/luau-exporter.js";

export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      engine: "VXC",
      error: "Method not allowed"
    });
  }

  res.setHeader("Cache-Control", "no-store, max-age=0");

  try {
    const body = req.body ?? {};
    const { code, options = {} } = body;

    if (typeof code !== "string" || !code.trim()) {
      return res.status(400).json({
        success: false,
        engine: "VXC",
        error: "Empty Luau source"
      });
    }

    if (Buffer.byteLength(code, "utf8") > 100000) {
      return res.status(413).json({
        success: false,
        engine: "VXC",
        error: "Source code too large"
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
        error: "Invalid options object"
      });
    }

    // Export tanpa Online Authorization
    const result = exportLuau(code, options);

    return res.status(200).json({
      success: true,
      engine: "VXC",
      ...result
    });

  } catch (error) {
    console.error("[VXC LUAU EXPORT]", error);

    return res.status(400).json({
      success: false,
      engine: "VXC",
      error: error.message || "Export failed"
    });
  }
}
