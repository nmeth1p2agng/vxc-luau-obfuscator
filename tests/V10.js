import test from "node:test";
import assert from "node:assert/strict";

process.env.VXC_AUTH_SECRET = "vxc-test-secret-0123456789abcdef-0123456789";
process.env.VERCEL_URL = "vxc-test.vercel.app";

const auth = await import("../src/security/online-auth.js");
const exporter = await import("../src/obfuscator/luau-exporter.js");

test("V10 ticket is valid and expires", () => {
  const now = 1_800_000_000_000;
  const issued = auth.createOnlineTicket({ now });
  assert.equal(auth.verifyOnlineTicket(issued.ticket, { now }).valid, true);
  assert.equal(auth.verifyOnlineTicket(issued.ticket, { now: now + 6 * 60_000 }).valid, false);
});

test("V10 ticket rejects tampering", () => {
  const issued = auth.createOnlineTicket();
  const altered = issued.ticket.slice(0, -1) + (issued.ticket.endsWith("A") ? "B" : "A");
  assert.equal(auth.verifyOnlineTicket(altered).valid, false);
});

test("exporter emits online authorization gate", () => {
  const issued = auth.createOnlineTicket();
  const result = exporter.exportLuau("local value = 10\nreturn value + 20", {
    onlineAuth: { url: auth.getAuthorizationUrl(), ticket: issued.ticket }
  });
  assert.equal(result.version, "10.0.0");
  assert.equal(result.authorization.mode, "online-required");
  assert.match(result.source, /vxc_online_authorize\(\)/);
  assert.ok(result.source.includes(issued.ticket));
});

test("exporter rejects unsafe authorization URL", () => {
  const issued = auth.createOnlineTicket();
  assert.throws(() => exporter.exportLuau("return 1", {
    onlineAuth: { url: "http://example.com/api/authorize", ticket: issued.ticket }
  }), /HTTPS/);
});
