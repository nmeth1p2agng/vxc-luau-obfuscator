import { verifyOnlineTicket } from "../src/security/online-auth.js";

export default function handler(req, res) {
  res.setHeader("Cache-Control", "no-store, max-age=0");
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ valid: false, error: "Method not allowed" });
  }

  try {
    const ticket = req.body && req.body.ticket;
    const result = verifyOnlineTicket(ticket);
    if (!result.valid) {
      return res.status(401).json({ valid: false, error: "Invalid or expired authorization ticket" });
    }
    return res.status(200).json({
      valid: true,
      packageId: result.packageId,
      expiresAt: result.expiresAt
    });
  } catch (error) {
    console.error("[VXC AUTHORIZE]", error);
    return res.status(503).json({ valid: false, error: "Authorization service unavailable" });
  }
}
