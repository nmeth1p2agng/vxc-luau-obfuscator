import { exportLuau } from "../src/obfuscator/luau-exporter.js";
import { createOnlineTicket, getAuthorizationUrl } from "../src/security/online-auth.js";

export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ success: false, engine: "VXC", error: "Method not allowed" });
  }

  try {
    const body = req.body ?? {};
    const { code, options = {} } = body;
    if (typeof code !== "string" || !code.trim()) {
      return res.status(400).json({ success: false, engine: "VXC", version: "10.0.0", error: "Empty Luau source" });
    }
    if (!options || typeof options !== "object" || Array.isArray(options)) {
      return res.status(400).json({ success: false, engine: "VXC", version: "10.0.0", error: "Invalid options object" });
    }

    const ticket = createOnlineTicket();
    const authorizationUrl = getAuthorizationUrl();
    const result = exportLuau(code, {
      ...options,
      onlineAuth: { url: authorizationUrl, ticket: ticket.ticket }
    });

    return res.status(200).json({
      success: true,
      engine: "VXC",
      ...result,
      authorization: {
        mode: "online-required",
        packageId: ticket.packageId,
        expiresAt: ticket.expiresAt,
        endpoint: authorizationUrl
      }
    });
  } catch (error) {
    console.error("[VXC LUAU EXPORT 10.0]", error);
    return res.status(400).json({ success: false, engine: "VXC", version: "10.0.0", error: error.message });
  }
}
