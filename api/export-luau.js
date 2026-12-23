import { exportLuau } from "../src/obfuscator/luau-exporter.js";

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
        error: "Empty Luau source"
      });
    }

    const result = exportLuau(code);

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
      version: "7.0.0",
      error: error.message
    });
  }
}
