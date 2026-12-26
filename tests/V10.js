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


test("V10 starts bounded debug diagnostics before the VM and stops after three seconds", () => {
  const result = exporter.exportLuau("return 42");
  const source = result.source;
  const debugStart = source.indexOf("_vxc_debugTask.spawn(function()");
  const debugWait = source.indexOf("_vxc_debugTask.wait(3)");
  const vmStart = source.indexOf("local function vx_run");
  assert.ok(debugStart >= 0, "debug task should be emitted");
  assert.ok(debugWait > debugStart, "startup should wait for the bounded window");
  assert.ok(vmStart > debugWait, "VM must start after startup diagnostics");
  assert.match(source, /_vxc_debugDelay=0\.1/);
  assert.match(source, /os\.clock\(\)-_vxc_debugStart\)<3/);
  assert.match(source, /_vxc_debugRunning=false/);
  assert.match(source, /\[VXC DEBUG\] Message #/);
  assert.match(source, /\[VXC WARNING\] Warning #/);
});
