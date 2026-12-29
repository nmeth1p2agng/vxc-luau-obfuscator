import test from "node:test";
import assert from "node:assert/strict";

process.env.VXC_AUTH_SECRET = "vxc-test-secret-0123456789abcdef-0123456789";
process.env.VERCEL_URL = "vxc-test.vercel.app";

const auth = await import("../src/security/online-auth.js");
const exporter = await import("../src/obfuscator/luau-exporter.js");
const shield = await import("../src/obfuscator/protection-layer.js");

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

test("V10 runtime keeps parser failures hard until the AST is complete", () => {
  const source = `local playerGui = game:GetService("Players").LocalPlayer:WaitForChild("PlayerGui")
local screenGui = Instance.new("ScreenGui")
screenGui.Name = "test"
screenGui.Parent = playerGui
local frame = Instance.new("Frame")
frame.Name = "Frame"
frame.Size = UDim2.new(0, 200, 0, 100)
frame.Position = UDim2.new(0.5, -100, 0.5, -50)
frame.BackgroundColor3 = Color3.fromRGB(240, 244, 248)
frame.BorderSizePixel = 0
frame.Parent = screenGui`;
  const result = exporter.exportLuau(source);
  assert.equal(result.version, "10.0.0");
  assert.match(result.source, /_vxc_parsing=true/);
  const parserGate = result.source.indexOf("_vxc_parsing=true");
  const firstPrefetch = result.source.lastIndexOf("nsem,narg,ntxt=read_tok()");
  const parseBlockStart = result.source.indexOf("local ast=parse_block");
  assert.ok(parserGate >= 0 && parserGate < firstPrefetch);
  assert.ok(firstPrefetch < parseBlockStart);
  assert.match(result.source, /ast-root/);
  assert.ok(result.instructionCount > 0);
});


test("V10 standard-shield export preserves GUI statement token stream", () => {
  const source = `local playerGui = game:GetService("Players").LocalPlayer:WaitForChild("PlayerGui")
local screenGui = Instance.new("ScreenGui")
screenGui.Name = "test"
screenGui.Parent = playerGui
local frame = Instance.new("Frame")
frame.Name = "Frame"
frame.Size = UDim2.new(0, 200, 0, 100)
frame.Position = UDim2.new(0.5, -100, 0.5, -50)
frame.BackgroundColor3 = Color3.fromRGB(240, 244, 248)
frame.BorderSizePixel = 0
frame.Parent = screenGui`;
  const result = exporter.exportLuau(source, { protection: { preset: "standard" } });
  const decoded = shield.decodeShieldSource(result.source);
  assert.equal(decoded.protected, true);
  assert.equal(decoded.payload.wordCount, result.instructionCount);
  assert.equal(decoded.payload.trailingBytes, 0);
  assert.equal(Object.keys(decoded.payload.map).length, 63);
  assert.match(result.source, /stat@/);
});


test("V10 compiles bounded startup diagnostics into the same obfuscated VM payload", () => {
  const result = exporter.exportLuau("return 42");
  const source = result.source;

  // Debug source must not remain as a readable prelude outside the VM.
  assert.equal(source.includes("_vxc_debugTask.spawn(function()"), false);
  assert.equal(source.includes("[VXC DEBUG]"), false);
  assert.equal(source.includes("[VXC WARNING]"), false);

  // The startup diagnostics contribute instructions to the generated program.
  assert.ok(result.tokenCount > 100);
  assert.ok(result.instructionCount > 100);
  assert.match(source, /local function vx_run/);
});


test("VXC Progressive Payload Decoding consumes each sealed cell once", () => {
  const result = exporter.exportLuau("local message = 'progressive payload'\nreturn message");
  assert.match(result.source, /local Z,H,C,W,M,R,D,T,MH,CH,NONE/);
  assert.match(result.source, /C\[i\]=\{\}\s*T\[i\]=true/);
  assert.match(result.source, /guard:cell-consumed/);
  assert.match(result.source, /guard:cell-state/);
});

test("soft guard does not impose an arbitrary eight-check lifetime limit", () => {
  const result = exporter.exportLuau(`local x=1
return x`, { protection: { preset: "standard" } });
  assert.equal(result.source.includes("guard:check-flood"), false);
  assert.equal(result.source.includes("if _check_n>8 then"), false);
});

test("timing stalls and executor debug hooks are not standalone failure conditions", () => {
  const result = exporter.exportLuau("return 1", { protection: { preset: "standard" } });
  assert.equal(result.source.includes("gethook"), false);
  assert.equal(result.source.includes("dt>1.5"), false);
  assert.equal(result.transforms.antiDebug, false);
  assert.equal(result.source.includes("if dt<0 then _fail(52) end"), false);
});

test("offline V2 periodic failure propagates to VM block execution", () => {
  const result = exporter.exportLuau(`local x=1
return x`, { v2: true });
  assert.ok(result.source.includes("_vxc_v2_failed=true"));
  assert.ok(result.source.includes("local SVXERR={}"));
  assert.match(result.source, /SVXERR,"(?:p[0-9a-f]+:|vxc:)runtime integrity validation failed"/);
});

test("V2C combines core VM integrity and offline V2 checks at entry and periodic rechecks", () => {
  const result = exporter.exportLuau(`local x=1
return x`, { v2: true });
  assert.ok(result.source.includes("local function _vxc_v2c_check()"));
  assert.ok(result.source.includes("local coreOk=check()"));
  assert.ok(result.source.includes("local v2Ok=_vxc_v2_check()"));
  assert.ok(result.source.includes("if not _vxc_v2c_check() then _vxc_v2_failed=true return end"));
  assert.match(result.source, /if not _vxc_v2c_check\(\) then error\("(?:p[0-9a-f]+:|vxc:)offline-v2 integrity validation failed",0\) end/);
});


test("VXC Per-Block Integrity validates groups of 16 payload cells", () => {
  const result = exporter.exportLuau(
    "local a='one' local b='two' local c='three' return a..b..c"
  );
  assert.match(result.source, /QB=16/);
  assert.match(result.source, /guard:block-seal/);
  assert.match(result.source, /guard:block-index/);
  assert.match(result.source, /Q=\{/);
});


test("VXC Instruction Validation V3 checks bounds, opcode semantics, operands, MAC and secondary seal before advancing", () => {
  const result = exporter.exportLuau("local value = 'instruction-check'\nreturn value");
  const source = result.source;
  assert.match(source, /local function _instruction_check\(w,index\)/);
  assert.match(source, /guard:instruction-index/);
  assert.match(source, /guard:opcode-range/);
  assert.match(source, /guard:opcode-semantic/);
  assert.match(source, /guard:operand-range/);
  assert.match(source, /guard:instruction-mac/);
  assert.match(source, /guard:instruction-seal/);
  assert.match(source, /guard:operand-consumed/);
  assert.match(source, /local s,a,pop=_instruction_check\(w,pc\)/);
  assert.ok(source.indexOf("local s,a,pop=_instruction_check(w,pc)") < source.indexOf("K=keyedStep(K,SK,pop,a,idx)"));
});

test("VXC Runtime State Integrity seals VM cursor and chain state", () => {
  const result = exporter.exportLuau("local value = 7\nreturn value");
  const source = result.source;
  assert.match(source, /guard:runtime-state/);
  assert.match(source, /local function _state_value\(\)/);
  assert.match(source, /local function _state_commit\(\)/);
  assert.match(source, /local function _state_check\(\)/);
  assert.match(source, /_state_check\(\)\s*_tok_n=_tok_n\+1/);
  assert.ok((source.match(/_state_commit\(\)/g) || []).length >= 3);
  assert.match(source, /_state_check\(\)[\s\S]{0,80}heartbeat\(\)/);
});


test("VXC Control Flow Integrity V1 seals typed parser block entry, exit and token transitions", () => {
  const result = exporter.exportLuau(`local function calculate(n)
  local total = 0
  for i = 1, n do
    if i % 2 == 0 then
      total = total + i
    else
      total = total + 1
    end
  end
  while total < 100 do
    total = total + 1
  end
  do
    local marker = total
    total = marker
  end
  return total
end
return calculate(10)`);
  const source = result.source;
  assert.match(source, /guard:control-flow-state/);
  assert.match(source, /guard:control-flow-entry/);
  assert.match(source, /guard:control-flow-exit/);
  assert.match(source, /local function _flow_enter\(kind\)/);
  assert.match(source, /local function _flow_leave\(kind\)/);
  assert.match(source, /parse_block\(\{[^}]+\},3\)/);
  assert.match(source, /parse_block\(\{[^}]+\},6\)/);
  assert.equal(result.transforms.controlFlowIntegrity, true);
  assert.ok(result.guardLayers.includes("parser-control-flow-state-integrity"));
});


test("VXC String Exposure Reduction V2 clears transient decoder references and consumed bytes", () => {
  const result = exporter.exportLuau("local message = 'temporary string buffer'\nreturn message");
  const source = result.source;
  // The current decoder keeps transient numeric bytes in `out` and returns
  // them to the recipe assembler; it no longer concatenates decoded strings.
  assert.match(source, /local function _dec_cell\(i\)/);
  assert.match(source, /local out=\{\}[\s\S]*?return out/);
  assert.match(source, /for j=1,#raw do raw\[j\]=0 end/);
  assert.match(source, /C\[i\]=\{\}\s*T\[i\]=true/);
  assert.equal(result.transforms.stringExposureReduction, true);
  assert.ok(result.guardLayers.includes("transient-string-buffer-reference-cleanup"));
});


test("VXC Runtime Memory Integrity V1 validates core table identity and dense cardinality", () => {
  const result = exporter.exportLuau("local value = {1, 2, 3}\nreturn value[2]");
  const source = result.source;
  assert.match(source, /local _mem_refs=\{\["C"\]=C,\["W"\]=W,\["R"\]=R,\["D"\]=D,\["Q"\]=Q,\["M"\]=M\}/);
  assert.match(source, /local _mem_sizes=\{\["C"\]=#C,\["W"\]=#W,\["R"\]=#R,\["D"\]=#D,\["Q"\]=#Q\}/);
  assert.match(source, /guard:memory-reference/);
  assert.match(source, /guard:memory-cardinality/);
  assert.match(source, /guard:memory-hole/);
  assert.match(source, /local function _mem_validate_table\(t,expected\)/);
  assert.equal(result.transforms.runtimeMemoryIntegrity, true);
  assert.ok(result.guardLayers.includes("runtime-memory-reference-integrity"));
  assert.ok(result.guardLayers.includes("runtime-memory-dense-cardinality-validation"));
});


test("protected rename preserves memory-reference and size table keys", () => {
  const result = exporter.exportLuau("local value = 17\nreturn value", {
    protection: { preset: "standard", randomizeNames: true, antiDecompile: true }
  });
  const source = result.source;
  for (const key of ["C", "W", "R", "D", "Q", "M"]) {
    assert.ok(source.includes(`[\"${key}\"]`), `missing literal memory key ${key}`);
  }
  assert.match(source, /\[\"M\"\]=/);
  assert.match(source, /\[\"M\"\]\s*=/);
  assert.doesNotMatch(source, /_mem_refs\.[CWRDQM]\b/);
  assert.doesNotMatch(source, /_mem_sizes\.[CWRDQM]\b/);
});

test("VXC Multi-Layer Integrity V3 binds opcode-map identity and independent manifest", () => {
  const result = exporter.exportLuau("local value = 17\nreturn value");
  const source = result.source;
  assert.match(source, /local _mem_refs=\{\["C"\]=C,\["W"\]=W,\["R"\]=R,\["D"\]=D,\["Q"\]=Q,\["M"\]=M\}/);
  assert.match(source, /local function _mem_map_fingerprint\(t\)/);
  assert.match(source, /local _mem_map_count,_mem_map_sum=_mem_map_fingerprint\(M\)/);
  assert.match(source, /guard:map-manifest/);
  assert.match(source, /M~=_mem_refs\[\"M\"\]/);
  assert.equal(result.transforms.multiLayerIntegrityV3, true);
  assert.ok(result.guardLayers.includes("opcode-map-reference-integrity-v3"));
  assert.ok(result.guardLayers.includes("cross-layer-opcode-map-manifest-v3"));
});


test("Stage 9 keeps modular validators and trap integrity without Executor Check", () => {
  const result = exporter.exportLuau("local value=7\nreturn value", {
    protection: { preset: "standard", executorCheck: true, trapProtection: true }
  });
  assert.equal(result.transforms.executorCheck, false);
  assert.equal(result.transforms.modularProtection, true);
  assert.equal(result.transforms.trapProtection, true);
  assert.equal(result.guardLayers.includes("executor-runtime-compatibility-check"), false);
  assert.ok(result.guardLayers.includes("modular-entry-and-periodic-coordination"));
  assert.ok(result.guardLayers.includes("vxc-trap-periodic-integrity"));
  assert.doesNotMatch(result.source, /_vxc_executor_check|unsupported runtime environment/);
  assert.match(result.source, /_vxc_modules_check/);
  assert.match(result.source, /p[0-9a-f]+:trap integrity validation failed/);
});

test("modular validators fail fast and soft failures stop startup and periodic VM work", () => {
  const result = exporter.exportLuau("local value=3\nreturn value", {
    protection: { preset: "standard" },
    v2: true
  });
  const source = result.source;
  for (const check of ["_payload", "_instructions", "_opcodes", "_runtime"]) {
    assert.ok(source.includes(`if not ${check}() then return false end`));
  }
  assert.match(source, /if not _vxc_modules_check\(\) then _vxc_v2_failed=true return end/);
  assert.match(source, /if _vxc_v2_failed then return end/);
  assert.match(source, /if _vxc_v2_failed or not coreOk then _vxc_v2_failed=true return false end/);
});


test("V10 throttles expensive runtime integrity scans without removing protection layers", () => {
  const result = exporter.exportLuau("local x=1\nreturn x", {
    protection: { preset: "standard" },
    v2: true
  });
  const source = result.source;

  // Full core/V2 scans are spaced out; lightweight state validation remains.
  assert.ok(source.includes("%121)+240"));
  assert.ok(source.includes("((SK%97)+257)"));
  assert.ok(source.includes("((SK%67)+97)"));
  assert.equal(source.includes("((SK%501)+900)"), false);
  assert.equal(source.includes("((SK%127)+257)"), false);
  assert.equal(source.includes("((SK%217)+503)"), false);
  assert.equal(source.includes("((SK%297)+701)"), false);
  assert.ok(source.includes("_vxc_modules_check"));
  assert.ok(source.includes("_vxc_v2c_check"));
  assert.ok(source.includes("_state_check()"));
});
