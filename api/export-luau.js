import { exportLuau } from "../src/obfuscator/luau-exporter.js";

const PROTECTION_KEYS = [
  "preset",
  "encryptTables",
  "antiDump",
  "antiDecompile",
  "trapProtection",
  "executorCheck",
  "antiHook",
  "antiDebug",
  "randomizeNames",
  "concealProtection",
  "requireGame",
  "autoKick",
  "poisonOnTamper",
  "kickMessage",
  "lockPlace",
  "lockUser",
  "watermark",
  "key"
];

function resolveOptions(body, options) {
  const opts = { ...options };
  if (opts.v2 === undefined && body.v2 !== undefined) opts.v2 = body.v2;

  if (opts.protection === undefined) {
    if (body.protection !== undefined) {
      opts.protection = body.protection;
    } else {
      const inline = {};
      for (const key of PROTECTION_KEYS) {
        if (body[key] !== undefined) inline[key] = body[key];
      }
      // Default: every exported script gets the standard shield unless the
      // caller explicitly opts out with protection: false.
      opts.protection = Object.keys(inline).length > 0 ? inline : { preset: "standard" };
    }
  } else if (
    opts.protection &&
    typeof opts.protection === "object" &&
    !Array.isArray(opts.protection)
  ) {
    // Allow mixing inline top-level protection fields with options.protection.
    const merged = { ...opts.protection };
    for (const key of PROTECTION_KEYS) {
      if (merged[key] === undefined && body[key] !== undefined) merged[key] = body[key];
    }
    opts.protection = merged;
  }

  return opts;
}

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

    const resolved = resolveOptions(body, options);

    // Online Authorization opsional: kalau options.onlineAuth diisi,
    // ticket akan diverifikasi saat script dijalankan (gate online).
    const result = exportLuau(code, resolved);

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
