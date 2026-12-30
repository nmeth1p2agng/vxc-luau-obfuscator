/**
 * VXC Anti-Tamper V2
 * Inspired by:
 *  - Roblox environment fingerprint / error-oracle attestation
 *  - Defenses against proxy-based dumpers (debug hooks, loadstring instrumentation)
 *
 * Soft-fail model: mark + optional _fail, does not hard-kill on every probe.
 * Avoids bit32 dependency where possible (Roblox Luau has bit32; pure fallbacks included).
 */

export const ANTI_TAMPER_V2_VERSION = "2.0.0";

/**
 * Environment fingerprint probes (subset of commercial env collectors).
 * Records behavioral signatures; fails only on clearly impossible results.
 */
export function buildEnvFingerprintLua() {
  return `
-- VXC Anti-Tamper V2: environment fingerprint (best-effort)
local function _vxc_bx(a,b)
local r,bit=0,1
for _=1,8 do
local aa,bb=a%2,b%2
if aa~=bb then r=r+bit end
a=(a-aa)/2
b=(b-bb)/2
bit=bit*2
end
return r
end
local function _vxc_env_fp()
local mod=4294967296
local h1,h2=112365269,4196069975
local function mix(v)
v=v%256
h1=(h1*65599+v+1)%mod
h2=(h2*65521+_vxc_bx(h1%256,v))%mod
end
pcall(function()
local g=game
if g==nil then return end
-- Workspace identity (common sandbox mismatch)
if type(workspace)=="userdata" or type(workspace)=="table" then
if g.Workspace~=nil and g.Workspace~=workspace then
if _vxc_mark then _vxc_mark(301) end
if type(_fail)=="function" then _fail(301) end
end
if workspace.Parent~=nil and workspace.Parent~=g then
if _vxc_mark then _vxc_mark(302) end
if type(_fail)=="function" then _fail(302) end
end
end
-- Error-oracle: invalid API calls should error with stable-ish messages
local ts=g:GetService("TweenService")
local ok1,err1=pcall(function() return ts:GetValue(0.5,{},Enum.EasingDirection.In) end)
if ok1 then
-- Unexpected success under real Roblox is suspicious
if _vxc_mark then _vxc_mark(303) end
elseif type(err1)=="string" then
mix(#err1)
for i=1,math.min(#err1,32) do mix(string.byte(err1,i)) end
end
local ok2,err2=pcall(function() return Vector3.FromAxis({}) end)
if not ok2 and type(err2)=="string" then
mix(#err2)
end
-- Enum presence
if Enum and Enum.Material and Enum.Material.Ice then
mix(Enum.Material.Ice.Value%256)
end
-- Native vs virtual nil-index difference (dumpers sometimes normalize errors)
local function native_chain(t,k) return t[k][k] end
local n_ok,n_err=pcall(native_chain,{})
local v_ok,v_err=pcall(function() local a,b=nil,nil return a[b] end)
if n_ok or v_ok then
if _vxc_mark then _vxc_mark(304) end
elseif type(n_err)=="string" and type(v_err)=="string" and n_err~=v_err then
-- Difference is expected on some VMs; only mix lengths
mix((#n_err+#v_err)%256)
end
end)
-- Fingerprint residual must stay finite
if h1~=h1 or h2~=h2 then
if _vxc_mark then _vxc_mark(305) end
if type(_fail)=="function" then _fail(305) end
end
return h1,h2
end
`.trim();
}

/**
 * Anti-dumper: detect common instrumentation used by proxy dumpers
 * (debug.sethook, replaced load/loadstring, metatable traps on _G).
 */
export function buildAntiDumperLua() {
  return `
-- VXC Anti-Tamper V2: anti-dumper / anti-instrumentation
local function _vxc_anti_dump()
-- debug.sethook presence + active hooks is a strong dumper signal
pcall(function()
local d=rawget(_G,"debug")
if type(d)~="table" then
local ok,v=pcall(function() return debug end)
if ok then d=v end
end
if type(d)=="table" and type(d.sethook)=="function" then
-- get hook if available
local gh=d.gethook
if type(gh)=="function" then
local ok,hook=pcall(gh)
if ok and hook~=nil then
if _vxc_mark then _vxc_mark(310) end
if type(_fail)=="function" then _fail(310) end
end
end
end
end)
-- loadstring/load identity: must remain callable functions
pcall(function()
local ls=loadstring or load
if type(ls)~="function" then
if _vxc_mark then _vxc_mark(311) end
if type(_fail)=="function" then _fail(311) end
return
end
-- Proxy dumpers often wrap loadstring; a pure identity call should still work
local ok,fn=pcall(ls,"return 1")
if ok and type(fn)=="function" then
local ok2,v=pcall(fn)
if not ok2 or v~=1 then
if _vxc_mark then _vxc_mark(312) end
if type(_fail)=="function" then _fail(312) end
end
end
end)
-- rawequal integrity (proxy objects sometimes break equality invariants)
pcall(function()
local t={}
if not rawequal(t,t) then
if _vxc_mark then _vxc_mark(313) end
if type(_fail)=="function" then _fail(313) end
end
end)
end
`.trim();
}

/**
 * Combined entry used by envscan / periodic recheck.
 */
export function buildAntiTamperV2Lua(seed = 1) {
  return [
    buildEnvFingerprintLua(),
    buildAntiDumperLua(),
    `
local function _vxc_anti_tamper_v2()
_vxc_anti_dump()
_vxc_env_fp()
end
`.trim()
  ].join("\n");
}
