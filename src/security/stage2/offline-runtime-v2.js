/**
 * VXC Protection V2 — offline runtime assessment.
 *
 * This is an additive runtime layer. It does not mutate V1 payload tables,
 * MACs, seals, parser state, or the existing protection-layer implementation.
 * It intentionally avoids treating executor inspection APIs (for example
 * debug.getconstants or dumpstring) as proof of tampering.
 */

export const OFFLINE_V2_VERSION = "2.0.0";

export function normalizeOfflineV2(value) {
  if (value === undefined || value === null || value === false) return null;
  if (value === true) return Object.freeze({ enabled: true });
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("V2 must be true, false, or an options object.");
  }
  if (value.enabled === false) return null;
  if (value.enabled !== undefined && value.enabled !== true) {
    throw new TypeError("V2 enabled must be a boolean.");
  }
  return Object.freeze({ enabled: true });
}

/** Luau code injected only when options.v2 is enabled. */
export function buildOfflineV2RuntimeLua() {
  return `
local _vxc_v2_type=type
local _vxc_v2_pcall=pcall
local _vxc_v2_tostring=tostring
local _vxc_v2_math=math
local _vxc_v2_floor=math and math.floor
local _vxc_v2_os=os
local _vxc_v2_clock=_vxc_v2_os and _vxc_v2_os.clock
local _vxc_v2_nan=0/0
local _vxc_v2_last=nil
local _vxc_v2_guid_checked=false
local function _vxc_v2_check()
  if type~=_vxc_v2_type or pcall~=_vxc_v2_pcall or tostring~=_vxc_v2_tostring then return false end
  if math~=_vxc_v2_math or type(math)~="table" or math.floor~=_vxc_v2_floor then return false end
  if _vxc_v2_nan==_vxc_v2_nan then return false end
  if type(_vxc_v2_floor)~="function" or _vxc_v2_floor(1.75)~=1 then return false end
  if type(_vxc_v2_clock)=="function" then
    local now=_vxc_v2_clock()
    if type(now)~="number" or now~=now then return false end
    if _vxc_v2_last~=nil and now<_vxc_v2_last then return false end
    _vxc_v2_last=now
  end
  if not _vxc_v2_guid_checked then
    _vxc_v2_guid_checked=true
    local ok,guid=_vxc_v2_pcall(function()
      local g=game
      if g==nil then return nil end
      local http=g:GetService("HttpService")
      return http:GenerateGUID(false)
    end)
    -- If HttpService is unavailable, skip this optional capability check.
    if ok and guid~=nil and (type(guid)~="string" or #guid<16) then return false end
  end
  return true
end
if not _vxc_v2_check() then return end
`.trim();
}

export function getOfflineV2Layers() {
  return [
    "v2-runtime-builtin-snapshot",
    "v2-monotonic-clock-check",
    "v2-nan-sanity-check",
    "v2-guid-format-sanity-check",
    "v2-silent-stop-on-validation-failure"
  ];
}
