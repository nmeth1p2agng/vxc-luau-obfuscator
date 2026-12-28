import test from "node:test";
import assert from "node:assert/strict";
import { sealJson, openJson } from "../src/security/stage2/secure-package.js";

const SECRET = "vxc-stage2-test-secret-material-at-least-32-bytes";

 test("Stage 2 authenticated package round-trips JSON", () => {
  const input = { version: 1, instructions: [1, 2, 3], label: "vxc-test" };
  const sealed = sealJson(input, { secret: SECRET });
  assert.equal(sealed.format, "VXC-SECURE-2");
  assert.deepEqual(openJson(sealed, { secret: SECRET }), input);
});

test("Stage 2 rejects ciphertext modification", () => {
  const sealed = sealJson({ payload: "integrity" }, { secret: SECRET });
  const changed = structuredClone(sealed);
  const bytes = Buffer.from(changed.envelope.ciphertext, "base64url");
  bytes[0] ^= 1;
  changed.envelope.ciphertext = bytes.toString("base64url");
  assert.throws(() => openJson(changed, { secret: SECRET }), /authentication failed/i);
});

test("Stage 2 rejects an incorrect secret", () => {
  const sealed = sealJson({ payload: "secret" }, { secret: SECRET });
  assert.throws(
    () => openJson(sealed, { secret: "wrong-secret-material-that-is-at-least-32-bytes" }),
    /authentication failed/i
  );
});
