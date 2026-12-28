import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createPackage, verifyPackage } from "../src/obfuscator/signing.js";

const SECRET = "vxc-test-secret-material-32-bytes-minimum";
const previousSecret = process.env.VXC_PACKAGE_AUTH_SECRET;
const previousRequired = process.env.VXC_REQUIRE_PACKAGE_HMAC;

function restoreEnvironment() {
  if (previousSecret === undefined) delete process.env.VXC_PACKAGE_AUTH_SECRET;
  else process.env.VXC_PACKAGE_AUTH_SECRET = previousSecret;
  if (previousRequired === undefined) delete process.env.VXC_REQUIRE_PACKAGE_HMAC;
  else process.env.VXC_REQUIRE_PACKAGE_HMAC = previousRequired;
}

test("package HMAC authenticates data with a server-held secret", () => {
  process.env.VXC_PACKAGE_AUTH_SECRET = SECRET;
  process.env.VXC_REQUIRE_PACKAGE_HMAC = "1";
  try {
    const pkg = createPackage({ format: "VXC-PACK-1", data: "YWJjMTIz" });
    assert.equal(pkg.auth.algorithm, "HMAC-SHA-256");
    assert.equal(verifyPackage(pkg).data, "YWJjMTIz");

    const modified = {
      ...pkg,
      data: "YWJjMTI0",
      checksum: pkg.checksum
    };
    assert.throws(() => verifyPackage(modified), /checksum mismatch/);

    const recomputedChecksum = {
      ...pkg,
      data: "YWJjMTI0"
    };
    // Recompute the public checksum to model an attacker who can edit the package.
    recomputedChecksum.checksum = createHash("sha256").update(recomputedChecksum.data).digest("hex");
    assert.throws(() => verifyPackage(recomputedChecksum), /authentication failed/);
  } finally {
    restoreEnvironment();
  }
});

test("strict mode rejects legacy packages without HMAC", () => {
  process.env.VXC_PACKAGE_AUTH_SECRET = SECRET;
  process.env.VXC_REQUIRE_PACKAGE_HMAC = "1";
  try {
    const data = "bGVnYWN5";
    const legacy = {
      format: "VXC-PACK-1",
      version: "6.0.0",
      data,
      checksum: createHash("sha256").update(data).digest("hex")
    };
    assert.throws(() => verifyPackage(legacy), /HMAC is required/);
  } finally {
    restoreEnvironment();
  }
});

test("legacy compatibility remains available when strict mode is disabled", () => {
  delete process.env.VXC_PACKAGE_AUTH_SECRET;
  delete process.env.VXC_REQUIRE_PACKAGE_HMAC;
  try {
    const data = "bGVnYWN5";
    const legacy = {
      format: "VXC-PACK-1",
      version: "6.0.0",
      data,
      checksum: createHash("sha256").update(data).digest("hex")
    };
    assert.equal(verifyPackage(legacy).data, data);
  } finally {
    restoreEnvironment();
  }
});

