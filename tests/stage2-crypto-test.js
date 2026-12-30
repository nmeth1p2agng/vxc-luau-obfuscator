import test from "node:test";
import assert from "node:assert/strict";
import { protectPackage, unprotectPackage, inspectPackage, selfTest } from "../src/security/stage2/vxc-stage2.js";

const SECRET = "vxc-stage2-test-secret-32-bytes-minimum";

test("Stage 2 module exposes native ESM exports", () => {
  assert.equal(typeof protectPackage, "function");
  assert.equal(typeof unprotectPackage, "function");
  assert.equal(typeof inspectPackage, "function");
  assert.equal(typeof selfTest, "function");
});

test("Stage 2 package round-trips without changing payload", () => {
  const input = Buffer.from("VXC Stage 2 connection test", "utf8");
  const envelope = protectPackage(input, { secret: SECRET });
  const output = unprotectPackage(envelope, { secret: SECRET });
  assert.deepEqual(output, input);
  assert.equal(inspectPackage(envelope).validStructure, true);
});

test("Stage 2 rejects modified ciphertext", () => {
  const envelope = protectPackage("VXC tamper test", { secret: SECRET });
  const altered = { ...envelope, ciphertext: envelope.ciphertext.slice(0, -1) + (envelope.ciphertext.endsWith("A") ? "B" : "A") };
  assert.throws(() => unprotectPackage(altered, { secret: SECRET }), error => error && (error.code === "ERR_VXC_AUTH_FAILED" || error.code === "ERR_VXC_PACKAGE_FIELD"));
});

test("Stage 2 self-test passes", () => {
  assert.equal(selfTest().success, true);
});
