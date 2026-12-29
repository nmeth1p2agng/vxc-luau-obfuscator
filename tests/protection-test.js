import test from "node:test";
import assert from "node:assert/strict";

import {
  SHIELD_VERSION,
  normalizeProtection,
  buildShieldPayload,
  computeWatermarkTag,
  decodeShieldSource,
  extractShieldMeta,
  parseShieldPayload,
  buildPrologueLua,
  getTrapProtectionNames
} from "../src/obfuscator/protection-layer.js";
import { exportLuau } from "../src/obfuscator/luau-exporter.js";
import exportLuauHandler from "../api/export-luau.js";

const SAMPLE = `local function add(a, b)
  return a + b
end
local t = {}
for i = 1, 5 do t[i] = add(i, i * 2) end
local sum = 0
for i = 1, 5 do sum += t[i] end
local s = "hello"
return sum + #s
`;

test("normalizeProtection applies presets", () => {
  const light = normalizeProtection({ preset: "light" });
  assert.equal(light.enabled, true);
  assert.equal(light.antiDebug, false);
  assert.equal(light.antiDump, true);
  assert.equal(light.antiDecompile, true);
  assert.equal(light.randomizeNames, false);
  assert.equal(light.autoKick, false);
  assert.equal(light.poisonOnTamper, false);

  const standard = normalizeProtection({ preset: "standard" });
  assert.equal(standard.autoKick, false);
  assert.equal(standard.antiDump, true);
  assert.equal(standard.antiDecompile, true);
  assert.equal(standard.poisonOnTamper, true);
  assert.equal(standard.antiDebug, false);

  const strict = normalizeProtection({ preset: "strict" });
  assert.equal(strict.antiDebug, false);
  assert.equal(strict.requireGame, true);
  assert.equal(strict.encryptTables, true);
  assert.equal(strict.autoKick, true);
  assert.equal(strict.poisonOnTamper, true);

  const custom = normalizeProtection({
    preset: "light",
    antiDebug: true,
    autoKick: true,
    poisonOnTamper: true,
    kickMessage: "Nope",
    lockPlace: [12345],
    lockUser: [777],
    watermark: "client-42"
  });
  assert.deepEqual(custom.lockPlace, [12345]);
  assert.deepEqual(custom.lockUser, [777]);
  assert.equal(custom.antiDebug, false);
  assert.equal(custom.autoKick, true);
  assert.equal(custom.poisonOnTamper, true);
  assert.equal(custom.kickMessage, "Nope");
  assert.equal(custom.watermark, "client-42");
});


test("Executor Check stays disabled for every preset and ignores legacy enable flags", () => {
  for (const preset of ["light", "standard", "strict"]) {
    const config = normalizeProtection({ preset, executorCheck: true });
    assert.equal(config.executorCheck, false);
    const result = exportLuau(SAMPLE, { protection: { preset, executorCheck: true } });
    assert.equal(result.transforms.executorCheck, false);
    assert.equal(result.guardLayers.includes("executor-runtime-compatibility-check"), false);
    assert.equal(result.source.includes("_vxc_executor_check"), false);
    assert.equal(result.source.includes("unsupported runtime environment"), false);
  }
});

test("Anti-debug probes stay disabled even when legacy config enables them", () => {
  for (const preset of ["light", "standard", "strict"]) {
    const config = normalizeProtection({ preset, antiDebug: true });
    assert.equal(config.antiDebug, false);
    const result = exportLuau(SAMPLE, { protection: { preset, antiDebug: true } });
    assert.equal(result.transforms.antiDebug, false);
    assert.equal(result.guardLayers.includes("timing-check"), false);
    assert.equal(result.guardLayers.includes("nan-check"), false);
    assert.equal(result.guardLayers.includes("guid-randomness-check"), false);
    assert.equal(result.guardLayers.includes("anti-env-log"), false);
    assert.doesNotMatch(result.source, /_vxc_envscan|_vxc_timing|_vxc_nancheck|_vxc_guidcheck|_vxc_envlog/);
  }
});

test("VXC Trap Protection is enabled by default and can be explicitly disabled", () => {
  const standard = normalizeProtection({ preset: "standard" });
  assert.equal(standard.trapProtection, true);
  const disabled = normalizeProtection({ preset: "standard", trapProtection: false });
  assert.equal(disabled.trapProtection, false);
});

test("VXC trap identifiers are seed-derived, repeatable, and distinct", () => {
  const first = getTrapProtectionNames(12345);
  const repeat = getTrapProtectionNames(12345);
  const other = getTrapProtectionNames(54321);
  assert.deepEqual(first, repeat);
  assert.notDeepEqual(first, other);
  assert.equal(new Set(Object.values(first)).size, Object.values(first).length);
  for (const name of Object.values(first)) assert.match(name, /^_q[a-z0-9]+$/);
});

test("VXC modular protection emits independent subsystem validators", () => {
  const enabled = exportLuau(SAMPLE, { protection: { preset: "standard" } });
  assert.equal(enabled.transforms.modularProtection, true);
  for (const layer of [
    "modular-payload-validation",
    "modular-instruction-validation",
    "modular-opcode-validation",
    "modular-runtime-validation",
    "modular-entry-and-periodic-coordination"
  ]) assert.ok(enabled.guardLayers.includes(layer));
  for (const marker of [
    "module:payload", "module:instructions", "module:opcodes",
    "module:runtime", "_vxc_modules_check"
  ]) assert.ok(enabled.source.includes(marker));

  const disabled = exportLuau(SAMPLE, { protection: false });
  assert.equal(disabled.transforms.modularProtection, false);
  assert.equal(disabled.source.includes("module:payload"), false);
});

test("VXC Trap Protection emits independent canary checks at entry and during VM rechecks", () => {
  const enabled = exportLuau(SAMPLE, { protection: { preset: "standard" } });
  assert.equal(enabled.transforms.trapProtection, true);
  assert.ok(enabled.guardLayers.includes("vxc-trap-static-canary"));
  assert.ok(enabled.guardLayers.includes("vxc-trap-function-reference"));
  assert.ok(enabled.guardLayers.includes("vxc-trap-periodic-integrity"));
  // Same reasoning as the executor check above: the prefix is randomized,
  // so only the fixed suffix of the error message is checked here.
  assert.ok(enabled.source.includes("trap integrity validation failed"));
  assert.match(enabled.source, /_q[a-z0-9]+/);
  assert.equal(enabled.source.includes("_vxc_trap_check"), false);
  assert.equal(enabled.source.includes("_trap_data"), false);

  const disabled = exportLuau(SAMPLE, {
    protection: { preset: "standard", trapProtection: false }
  });
  assert.equal(disabled.transforms.trapProtection, false);
  assert.equal(disabled.source.includes("trap integrity validation failed"), false);
});

test("soft presets omit optional auto-kick runtime while strict preserves it", () => {
  const light = buildPrologueLua(normalizeProtection({ preset: "light" }), "vxc:");
  const standard = buildPrologueLua(normalizeProtection({ preset: "standard" }), "vxc:");
  const strict = buildPrologueLua(normalizeProtection({ preset: "strict" }), "vxc:");

  for (const source of [light, standard]) {
    assert.equal(source.includes("local function _forceKick"), false);
    assert.equal(source.includes("local function _maybeFail"), false);
    assert.equal(source.includes("_lp:Kick("), false);
  }

  assert.equal(strict.includes("local function _forceKick"), true);
  assert.equal(strict.includes("local function _maybeFail"), true);
  assert.equal(strict.includes("_lp:Kick("), true);
});

test("exported Luau is a single line in every mode", () => {
  for (const options of [
    {},
    { protection: { preset: "standard" } },
    { protection: { preset: "strict" } }
  ]) {
    const result = exportLuau(SAMPLE, options);
    assert.equal(/[\r\n]/.test(result.source), false);
    assert.ok(result.source.length > 0);
  }
});


test("runtime guard uses private snapshots, portable debug checks and keyed session integrity", () => {
  const result = exportLuau(SAMPLE, { protection: { preset: "standard" } });
  const source = result.source;
  assert.equal(/\\b_P\\b/.test(source), false);
  assert.equal(source.includes("getinfo"), false);
  assert.equal(source.includes("gethook"), false);
  assert.equal(source.includes("getconstants"), false);
  assert.equal(source.includes("getproto"), false);
  assert.ok(source.includes("_vxc_corrupt=_corrupt"));
  assert.ok(source.includes("os.time()"));
  assert.ok(source.includes("os.clock()"));
  assert.ok(source.includes("math.random()"));
  assert.ok(source.includes("keyedStep"));
  assert.ok(source.includes("keyedSeed(SK,"));
});

test("tamper module binds the VM corruption closure and validates it before failure handling", () => {
  const result = exportLuau(SAMPLE, { protection: { preset: "standard" } });
  const source = result.source;
  assert.ok(source.includes("local _vxc_at_ref=nil"));
  assert.ok(source.includes("local function _vxc_at_bind()"));
  assert.ok(source.includes("local function _vxc_at_verify()"));
  assert.ok(source.includes("_vxc_corrupt=_corrupt"));
  assert.ok(source.includes("if _vxc_at_bind then _vxc_at_bind() end"));
  assert.ok(source.includes('if not _vxc_at_verify() then error("integrity",0) end'));
  assert.ok(result.shield.layers.includes("corrupt-reference-binding"));
  assert.ok(result.shield.layers.includes("payload-lifetime-cleanup"));
  assert.ok(result.shield.layers.includes("vm-word-instruction-encoding"));
});

test("executor compatibility probes do not treat scheduler, RNG, or optional globals as tampering", () => {
  const result = exportLuau(SAMPLE, { protection: { preset: "standard" } });
  const source = result.source;
  assert.equal(source.includes("local oks,s=pcall(math.sqrt,-1)"), false);
  assert.equal(source.includes('if type(print)~="function" or type(warn)~="function" then _fail(81) end'), false);
  assert.equal(source.includes("if dup>=8 then _fail(73) end"), false);
});

test("unreliable analysis-tool presence checks and string.dump monkeypatch are not injected", () => {
  const result = exportLuau(SAMPLE, { protection: { preset: "strict" } });
  assert.equal(result.source.includes("string.dump = function"), false);
  assert.equal(result.source.includes('"decompile"'), false);
  assert.equal(result.source.includes('"getconstants"'), false);
  assert.equal(result.source.includes('"dumpstring"'), false);
});

test("generated runtime uses Roblox/Lua 5.1 compatible unpack resolution", () => {
  const result = exportLuau(SAMPLE, { protection: { preset: "standard" } });
  assert.ok(result.source.includes("local _vxc_unpack=(table and table.unpack) or unpack"));
  assert.ok(result.source.includes("return _vxc_unpack(r,1,r.n)"));
  assert.equal(result.source.includes("return table.unpack(r,1,r.n)"), false);
});

test("normalizeProtection rejects invalid input", () => {
  assert.throws(() => normalizeProtection({ preset: "nope" }), /Unknown protection preset/);
  assert.throws(() => normalizeProtection({ lockPlace: ["1"] }), /non-negative integer/);
  assert.throws(() => normalizeProtection({ watermark: "" }), /watermark/);
  assert.throws(() => normalizeProtection("yes"), /Invalid protection configuration/);
});

test("encrypted payload decoder uses exact 32-bit LCG arithmetic", () => {
  const result = exportLuau(SAMPLE, { protection: { preset: "standard" } });
  assert.ok(result.source.includes("local function _next32(_s)"));
  assert.ok(result.source.includes("_ks=_next32(_ks)"));
  assert.equal(result.source.includes("_ks=(_ks*1664525+1013904223)%4294967296"), false);

  const luaCompatibleNext = (state) => {
    const lo = state % 65536;
    const hi = Math.floor(state / 65536);
    const low = lo * 1664525 + 1013904223;
    const carry = Math.floor(low / 65536);
    const high = (hi * 1664525 + carry) % 65536;
    return high * 65536 + (low % 65536);
  };
  for (const state of [1, 0xffffffff, 0x12345678, 0x80000000, 0x7fffffff]) {
    assert.equal(luaCompatibleNext(state), (Math.imul(state, 1664525) + 1013904223) >>> 0);
  }
});

test("payload blob round-trips through the decoder", () => {
  const result = exportLuau(SAMPLE, { protection: { preset: "standard", watermark: "build-7" } });
  const decoded = decodeShieldSource(result.source);
  assert.equal(decoded.protected, true);
  const payload = decoded.payload;

  assert.equal(payload.wordCount, result.instructionCount);
  assert.equal(payload.cellCount, result.cellCount);
  assert.equal(payload.trailingBytes, 0);
  assert.equal(payload.words.length, result.instructionCount);
  assert.equal(payload.wordChecks.length, result.instructionCount);
  assert.equal(payload.cellChecks.length, result.cellCount);
  assert.equal(payload.tag, computeWatermarkTag("build-7"));
  assert.equal(Object.keys(payload.map).length, 63);
});


test("anti-decompile is present in the emitted encrypted VM payload", () => {
  const sourceCode = "local privateIdentifier = 481; local privateText = \"vxc-private-payload-marker\"; return privateIdentifier, privateText";
  const enabled = exportLuau(sourceCode, { protection: { preset: "standard", antiDecompile: true } });
  const decoded = decodeShieldSource(enabled.source);

  assert.equal(enabled.transforms.antiDecompile, true);
  assert.ok(enabled.shield.layers.includes("tokenized-word-instruction-vm"));
  assert.ok(enabled.shield.layers.includes("per-build-runtime-symbol-renaming"));
  assert.equal(decoded.protected, true);
  assert.ok(decoded.payload.wordCount > 0);
  assert.ok(decoded.payload.words.length > 0);
  assert.equal(enabled.source.includes("privateIdentifier"), false);
  assert.equal(enabled.source.includes("vxc-private-payload-marker"), false);
});

test("anti-dump clears transient decoder buffers and anti-decompile randomizes runtime symbols", () => {
  const enabled = exportLuau(SAMPLE, { protection: { preset: "light" } });
  assert.equal(enabled.transforms.antiDump, true);
  assert.equal(enabled.transforms.antiDecompile, true);
  assert.ok(enabled.shield.layers.includes("transient-decoder-buffer-cleanup"));
  assert.ok(enabled.shield.layers.includes("one-shot-vm-payload-cleanup"));
  assert.ok(enabled.shield.layers.includes("per-build-runtime-symbol-renaming"));
  assert.ok(enabled.source.includes('_B=""'));
  assert.ok(enabled.source.includes('_A=""'));

  const disabled = exportLuau(SAMPLE, {
    protection: { preset: "light", antiDump: false, antiDecompile: false }
  });
  assert.equal(disabled.transforms.antiDump, false);
  assert.equal(disabled.transforms.antiDecompile, false);
  assert.equal(disabled.shield.layers.includes("transient-decoder-buffer-cleanup"), false);
  assert.equal(disabled.shield.layers.includes("per-build-runtime-symbol-renaming"), false);
});

test("parseShieldPayload rejects truncated buffers", () => {
  assert.throws(() => parseShieldPayload(Buffer.alloc(3)), /truncated/);
});

test("protection layers are reported and plaintext instruction blob is gone", () => {
  const plain = exportLuau(SAMPLE, {});
  assert.equal(plain.shield.enabled, false);
  assert.equal(plain.shield.layers.length, 0);
  assert.ok(plain.source.includes("W={"));

  const shielded = exportLuau(SAMPLE, { protection: { preset: "strict", lockPlace: [1] } });
  assert.equal(shielded.shield.enabled, true);
  assert.equal(shielded.shield.version, SHIELD_VERSION);
  assert.ok(shielded.shield.layers.includes("encrypted-payload-blob"));
  assert.ok(shielded.shield.layers.includes("runtime-builtin-attestation"));
  assert.equal(shielded.shield.layers.includes("anti-debug-hook-detection"), false);
  assert.equal(shielded.transforms.antiDebug, false);
  assert.ok(shielded.shield.layers.includes("poisoned-state"));
  assert.ok(shielded.shield.layers.includes("auto-kick-on-tamper"));
  assert.ok(shielded.shield.layers.includes("place-lock"));
  assert.ok(shielded.source.includes('local _B="'));
  assert.ok(!shielded.source.includes("W={"));
  assert.ok(shielded.source.includes("_P.mark") || shielded.source.includes("mark"));
  assert.equal(shielded.transforms.autoKick, true);
  assert.equal(shielded.transforms.poisonOnTamper, true);
});

test("offline export does not call the online authorization gate", () => {
  const offline = exportLuau(SAMPLE, { protection: true });
  const gateCalls = offline.source
    .split("\n")
    .filter((line) => /^\s*vxc_online_authorize\(\)\s*$/.test(line));
  assert.equal(gateCalls.length, 0);
  assert.equal(offline.authorization.mode, "offline");
});

test("watermark metadata can be extracted from the exported script", () => {
  const result = exportLuau(SAMPLE, { protection: { watermark: "client-42" } });
  const meta = extractShieldMeta(result.source);
  assert.equal(meta.protected, true);
  assert.equal(meta.watermarkTag, result.shield.watermarkTag);
  assert.equal(meta.watermarkTag, computeWatermarkTag("client-42"));
  assert.equal(extractShieldMeta(exportLuau(SAMPLE, {}).source).protected, false);
});

test("invalid protection URL / availability validation still holds", () => {
  assert.throws(
    () => exportLuau(SAMPLE, { protection: { lockPlace: [-1] } }),
    /non-negative integer/
  );
});

function invokeHandler(body) {
  let statusCode = 200;
  let payload = null;
  const headers = {};
  const res = {
    setHeader(key, value) { headers[key] = value; },
    status(code) { statusCode = code; return this; },
    json(data) { payload = data; return this; }
  };
  exportLuauHandler({ method: "POST", body }, res);
  return { statusCode, payload, headers };
}

test("export API defaults to the standard shield", () => {
  const { statusCode, payload } = invokeHandler({ code: SAMPLE });
  assert.equal(statusCode, 200);
  assert.equal(payload.success, true);
  assert.equal(payload.shield.enabled, true);
  assert.equal(payload.shield.preset, "standard");
  assert.ok(payload.protection.includes("+SHIELD"));
});

test("export API accepts top-level protection flags and explicit opt-out", () => {
  const locked = invokeHandler({
    code: SAMPLE,
    preset: "strict",
    lockPlace: [999],
    watermark: "server"
  });
  assert.equal(locked.statusCode, 200);
  assert.equal(locked.payload.shield.preset, "strict");
  assert.ok(locked.payload.shield.layers.includes("place-lock"));
  assert.ok(locked.payload.shield.layers.includes("user-lock") === false);
  assert.ok(locked.payload.shield.watermarkTag);

  const off = invokeHandler({ code: SAMPLE, options: { protection: false } });
  assert.equal(off.statusCode, 200);
  assert.equal(off.payload.shield.enabled, false);

  const inline = invokeHandler({ code: SAMPLE, antiDump: false, antiDecompile: false });
  assert.equal(inline.statusCode, 200);
  assert.equal(inline.payload.transforms.antiDump, false);
  assert.equal(inline.payload.transforms.antiDecompile, false);
});

test("export API rejects invalid protection options", () => {
  const bad = invokeHandler({ code: SAMPLE, protection: { preset: "bogus" } });
  assert.equal(bad.statusCode, 400);
  assert.equal(bad.payload.success, false);
});

test("export API ignores legacy top-level executorCheck enable option", () => {
  const enabled = invokeHandler({ code: SAMPLE, executorCheck: true });
  assert.equal(enabled.statusCode, 200);
  assert.equal(enabled.payload.transforms.executorCheck, false);
  const disabled = invokeHandler({ code: SAMPLE, executorCheck: false });
  assert.equal(disabled.statusCode, 200);
  assert.equal(disabled.payload.transforms.executorCheck, false);
});

test("export API accepts top-level trapProtection option", () => {
  const enabled = invokeHandler({ code: SAMPLE, trapProtection: true });
  assert.equal(enabled.statusCode, 200);
  assert.equal(enabled.payload.transforms.trapProtection, true);
  const disabled = invokeHandler({ code: SAMPLE, trapProtection: false });
  assert.equal(disabled.statusCode, 200);
  assert.equal(disabled.payload.transforms.trapProtection, false);
});

test("export API enables offline V2 from a top-level flag", () => {
  const result = invokeHandler({ code: SAMPLE, v2: true });
  assert.equal(result.statusCode, 200);
  assert.equal(result.payload.v2.enabled, true);
  assert.equal(result.payload.v2.mode, "offline");
  assert.ok(result.payload.protection.includes("+VXC-PROTECTION-V2-OFFLINE"));
  assert.equal(result.payload.authorization.mode, "offline");
});
