import test from "node:test";
import assert from "node:assert/strict";
import { exportLuau } from "../src/obfuscator/luau-exporter.js";
import { normalizeOfflineV2, OFFLINE_V2_VERSION } from "../src/security/stage2/offline-runtime-v2.js";

test("V2 offline runtime is opt-in and leaves default V1 output path unchanged", () => {
  const source = "local value=12; return value";
  const legacy = exportLuau(source, { seed: 123456 });
  const v2 = exportLuau(source, { seed: 123456, v2: true });
  assert.equal(legacy.v2.enabled, false);
  assert.equal(v2.v2.enabled, true);
  assert.equal(v2.v2.version, OFFLINE_V2_VERSION);
  assert.match(v2.source, /_vxc_v2_check/);
  assert.match(v2.source, /_vxc_v2_nan/);
  assert.match(v2.source, /GenerateGUID/);
  assert.equal(legacy.source.includes("_vxc_v2_check"), false);
  assert.equal(legacy.instructionCount, v2.instructionCount);
});

test("V2 stops silently on failed runtime assessment without corrupting V1 tables", () => {
  const result = exportLuau("return 7", { v2: true, seed: 123456 });
  assert.match(result.source, /if not _vxc_v2_check\(\) then return end/);
  assert.equal(result.source.includes("_vxc_v2_check() then _corrupt"), false);
  assert.ok(result.guardLayers.includes("v2-runtime-builtin-snapshot"));
});

test("V2 is offline and rejects online authorization configuration", () => {
  assert.throws(
    () => exportLuau("return 1", { v2: true, onlineAuth: { url: "https://example.com", ticket: "abc.def" } }),
    /offline and cannot use onlineAuth/
  );
});

test("V2 option validation is strict", () => {
  assert.equal(normalizeOfflineV2(false), null);
  assert.equal(normalizeOfflineV2(true).enabled, true);
  assert.throws(() => normalizeOfflineV2("yes"), /V2 must be true/);
});
