/**
 * Obscura-inspired protection helpers for VXC.
 * Ported concepts (not a full Python pipeline):
 *  - opaque predicates (always-true / always-false)
 *  - dead-code trap islands
 *  - lightweight integrity canaries
 *
 * Intentionally does NOT error on executor globals (getgenv, syn, ...):
 * VXC targets Roblox executor environments where those APIs are normal.
 */

/**
 * Build Lua that defines opaque-predicate helpers and a periodic canary.
 * Soft-fail via _fail when available; otherwise no-op.
 */
export function buildOpaqueGuardsLua(seed = 1) {
  const s = (seed >>> 0) || 1;
  // Deterministic-looking constants derived from seed
  const a = 3 + (s % 17);
  const b = 5 + (s % 13);
  const p = 17 + (s % 19); // small prime-ish

  return `
-- Obscura-inspired opaque guards (VXC soft-fail model)
local function _vxc_op_true()
-- (x*x)>=0 and type(nil)=="nil" style predicates
local x=${a}
if not ((x*x)>=0) then if _vxc_mark then _vxc_mark(201) end if type(_fail)=="function" then _fail(201) end return false end
if type(nil)~="nil" then if _vxc_mark then _vxc_mark(202) end if type(_fail)=="function" then _fail(202) end return false end
-- modular identity: (n % p) == ((n % p + p) % p)
local n=${b}*x+${s % 97}
local r=n%${p}
if r~=((r+${p})%${p}) then if _vxc_mark then _vxc_mark(203) end if type(_fail)=="function" then _fail(203) end return false end
return true
end
local function _vxc_op_false()
-- Always-false decoy: x*x < 0
local x=${a}+1
return (x*x)<0
end
local function _vxc_dead_island()
-- Dead code: only runs if opaque false flips (never under normal Lua)
if _vxc_op_false() then
local _j=${s % 1000}
_j=_j*3+1
if type(error)=="function" then error("vxc-dead",0) end
end
end
local function _vxc_obscura_canary()
_vxc_dead_island()
if not _vxc_op_true() then
if _vxc_mark then _vxc_mark(210) end
if type(_fail)=="function" then _fail(210) end
return false
end
return true
end
`.trim();
}

/**
 * Lightweight surface scan inspired by Obscura anti-tamper.
 * Only flags *replacement* of core builtins already attested by _vxc_guard,
 * plus a RunService presence probe when game exists (best-effort).
 */
export function buildObscuraEnvExtraLua() {
  return `
local function _vxc_obscura_env()
pcall(function()
local g=game
if g==nil then return end
-- RunService should be reachable in a normal Roblox host
local ok,rs=pcall(function() return g:GetService(string.char(82,117,110,83,101,114,118,105,99,101)) end)
if ok and rs~=nil then
local ts=tostring(rs)
if type(ts)~="string" then
if _vxc_mark then _vxc_mark(220) end
if type(_fail)=="function" then _fail(220) end
end
end
end)
end
`.trim();
}

export const OBSCURA_GUARD_VERSION = "1.0.0-vxc";
