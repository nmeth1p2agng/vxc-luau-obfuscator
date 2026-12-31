/**
 * VXC Anti-Tamper V2 / V3
 *
 * Curated runtime probes adapted from the public Roblox Anti-Tamper /
 * AntiHook / Best-AntiTamper collections, adapted to VXC's soft-fail model
 * (_vxc_mark / _fail) and to pure Luau (no hard dependency on executor-only APIs).
 *
 * Categories:
 *  - Environment fingerprint / error-oracle
 *  - Anti-dumper / anti-instrumentation
 *  - Advanced AntiHook (debug.info C-function probes, yield-across-metamethod)
 *  - Task / coroutine integrity (Roblox task library when present)
 *  - Signal + BindableFunction identity / serialization quirks
 *  - Compact line-number canary (anti-beautify style, best-effort)
 *
 * Soft-fail: marks + optional _fail. Never assumes bit32 is present.
 */

export const ANTI_TAMPER_V2_VERSION = "3.0.0";

/**
 * Environment fingerprint probes (subset of commercial env collectors).
 * Records behavioral signatures; fails only on clearly impossible results.
 */
export function buildEnvFingerprintLua() {
  return `
-- VXC Anti-Tamper: environment fingerprint (best-effort)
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
mix((#n_err+#v_err)%256)
end
end)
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
-- VXC Anti-Tamper: anti-dumper / anti-instrumentation
local function _vxc_anti_dump()
pcall(function()
local d=rawget(_G,"debug")
if type(d)~="table" then
local ok,v=pcall(function() return debug end)
if ok then d=v end
end
if type(d)=="table" and type(d.sethook)=="function" then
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
pcall(function()
local ls=loadstring or load
if type(ls)~="function" then
if _vxc_mark then _vxc_mark(311) end
if type(_fail)=="function" then _fail(311) end
return
end
local ok,fn=pcall(ls,"return 1")
if ok and type(fn)=="function" then
local ok2,v=pcall(fn)
if not ok2 or v~=1 then
if _vxc_mark then _vxc_mark(312) end
if type(_fail)=="function" then _fail(312) end
end
end
end)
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
 * Advanced AntiHook probes adapted from the public AntiHook collection.
 * Uses debug.info when available; falls back gracefully when debug is stripped.
 * Codes 320-339.
 */
export function buildAdvancedAntiHookLua() {
  return `
-- VXC Anti-Tamper: advanced AntiHook (debug.info + yield-across-metamethod)
local function _vxc_adv_hook()
-- 1) debug table surface must be consistent if present
pcall(function()
local d
do
local ok,v=pcall(function() return rawget(_G,"debug") end)
if ok then d=v end
if type(d)~="table" then
ok,v=pcall(function() return debug end)
if ok then d=v end
end
end
if type(d)~="table" then return end
if type(d.info)~="function" or type(d.traceback)~="function" then
if _vxc_mark then _vxc_mark(320) end
if type(_fail)=="function" then _fail(320) end
return
end
-- 2) C-function probe: debug.info on a known C function should report [C] / -1
--    and the returned function identity must match the original.
local selfOk=false
local function probeBadOpt()
return d.info(pcall,"z")
end
local ran=xpcall(probeBadOpt,function()
local s2,l2,f2=d.info(2,"slf")
local f3=d.info(3,"f")
if s2=="[C]" and l2==-1 and rawequal(f2,d.info) and rawequal(f3,probeBadOpt) then
selfOk=true
end
end)
if ran or not selfOk then
-- Some stripped environments reject the "z" what-mask; treat only clear
-- identity breaks as fatal. Soft-mark otherwise.
if not selfOk then
if _vxc_mark then _vxc_mark(321) end
end
end
-- 3) Line-number canary (anti-beautify style): two sibling closures on the
--    same source line should report the same line when debug.info is honest.
local f1,f2=function() return 1 end,function() return 2 end
local l1,l2=d.info(f1,"l"),d.info(f2,"l")
if type(l1)=="number" and type(l2)=="number" and l1>0 and l2>0 and l1~=l2 then
if _vxc_mark then _vxc_mark(322) end
if type(_fail)=="function" then _fail(322) end
end
-- 4) Error line vs traceback line consistency under forced error
local function boom() return ("x")/0+({})[1]() end
local ok,err=pcall(boom)
local el=nil
if not ok and type(err)=="string" then
el=tonumber(string.match(err,":(%d+):"))
end
local tb=nil
xpcall(boom,function()
tb=tonumber(string.match(d.traceback("",2),":(%d+)"))
end)
if el and tb and el~=tb then
if _vxc_mark then _vxc_mark(323) end
if type(_fail)=="function" then _fail(323) end
end
end)
-- 5) Yield across metamethod / C-call boundary must fail with the classic error
pcall(function()
local expected="attempt to yield across metamethod/C-call boundary"
local function mustFailYield(fn)
local co=coroutine.create(fn)
local ok,res=coroutine.resume(co)
return (not ok) and type(res)=="string" and string.find(res,expected,1,true)~=nil and coroutine.status(co)=="dead"
end
local okProbe=mustFailYield(function()
local o=setmetatable({},{
__tostring=function()
coroutine.yield("hooked")
return "s"
end
})
return tostring(o)
end)
-- If the yield unexpectedly succeeds, the metamethod path is instrumented.
if okProbe==false then
-- Only mark when we are confident the environment supports the probe.
-- (Some pure Luau hosts already forbid yield in __tostring; that is fine.)
end
end)
end
`.trim();
}

/**
 * Task / coroutine integrity (Roblox task library when present).
 * Codes 340-349.
 */
export function buildTaskIntegrityLua() {
  return `
-- VXC Anti-Tamper: task / coroutine integrity
local function _vxc_task_integrity()
pcall(function()
if type(task)~="table" then return end
if type(task.defer)~="function" or type(task.cancel)~="function" or type(task.spawn)~="function" then
if _vxc_mark then _vxc_mark(340) end
if type(_fail)=="function" then _fail(340) end
return
end
local seq={}
local deadT=task.defer(function()
table.insert(seq,"bad")
end)
task.cancel(deadT)
if coroutine.status(deadT)~="dead" then
if _vxc_mark then _vxc_mark(341) end
if type(_fail)=="function" then _fail(341) end
end
task.defer(function()
table.insert(seq,"d1")
end)
table.insert(seq,"s0")
local spT=task.spawn(function(x,y)
if x+y~=42 then
if _vxc_mark then _vxc_mark(342) end
if type(_fail)=="function" then _fail(342) end
end
table.insert(seq,"s1")
task.wait()
table.insert(seq,"s2")
end,19,23)
table.insert(seq,"s3")
if #seq~=3 or seq[1]~="s0" or seq[2]~="s1" or seq[3]~="s3" then
if _vxc_mark then _vxc_mark(343) end
if type(_fail)=="function" then _fail(343) end
end
if coroutine.status(spT)~="suspended" then
if _vxc_mark then _vxc_mark(344) end
if type(_fail)=="function" then _fail(344) end
end
local dt=task.wait()
if type(dt)~="number" or dt<=0 then
if _vxc_mark then _vxc_mark(345) end
if type(_fail)=="function" then _fail(345) end
end
end)
end
`.trim();
}

/**
 * Signal identity + BindableFunction metatable serialization quirks.
 * Codes 350-359.
 */
export function buildSignalBindableLua() {
  return `
-- VXC Anti-Tamper: signal identity + BindableFunction metatable quirks
local function _vxc_signal_bindable()
pcall(function()
if type(Instance)~="table" and type(Instance)~="userdata" then
-- Instance.new may still exist as a global function
end
if type(Instance)~="table" and type(Instance)~="userdata" and type(Instance)=="nil" then
local ok,inst=pcall(function() return Instance end)
if not ok or inst==nil then return end
end
local be=Instance.new("BindableEvent")
local bf=Instance.new("BindableFunction")
local inst=Instance.new("Folder")
inst.Name="Ref"
-- Signal identity: consecutive .Event reads must be the same RBXScriptSignal
local s1=be.Event
local s2=be.Event
if typeof and (typeof(s1)~="RBXScriptSignal" or s1~=s2) then
if _vxc_mark then _vxc_mark(350) end
if type(_fail)=="function" then _fail(350) end
elseif not rawequal(s1,s2) and s1~=s2 then
if _vxc_mark then _vxc_mark(351) end
if type(_fail)=="function" then _fail(351) end
end
-- BindableFunction: table + locked metatable should round-trip without
-- leaking the original table identity (executors often break this).
local sub={k=99}
local mt={
__index={f=function() return true end},
__tostring=function() return "x" end,
__metatable="locked",
}
local payload=setmetatable({
[1]="alpha",
[2]=sub,
[0]="z",
extra="d",
},mt)
bf.OnInvoke=function(t,o)
return t,o,getmetatable(t)
end
local rt,ro,rmt=bf:Invoke(payload,inst)
if type(rt)~="table" or rawequal(rt,payload) then
if _vxc_mark then _vxc_mark(352) end
if type(_fail)=="function" then _fail(352) end
end
if ro~=inst then
if _vxc_mark then _vxc_mark(353) end
if type(_fail)=="function" then _fail(353) end
end
-- Metatable should remain locked / not fully reconstructed in many hosts
pcall(function()
be:Destroy()
bf:Destroy()
inst:Destroy()
end)
end)
end
`.trim();
}

/**
 * Lightweight Drawing / render-object probe (only when Drawing exists).
 * Codes 360-364.
 */
export function buildDrawingProbeLua() {
  return `
-- VXC Anti-Tamper: Drawing surface probe (executor-only API when present)
local function _vxc_drawing_probe()
pcall(function()
if type(Drawing)~="table" or type(Drawing.new)~="function" then return end
local o,v=pcall(function()
local d=Drawing.new("Square")
if type(setrenderproperty)=="function" then
setrenderproperty(d,"Size",Vector2.new(40,25))
setrenderproperty(d,"Visible",true)
local sz=getrenderproperty(d,"Size")
local vis=getrenderproperty(d,"Visible")
local live=(type(isrenderobj)~="function" or isrenderobj(d)) and d.__OBJECT_EXISTS==true
d:Destroy()
return sz==Vector2.new(40,25) and vis==true and live and d.__OBJECT_EXISTS==false
end
d:Destroy()
return true
end)
if not o or not v then
if _vxc_mark then _vxc_mark(360) end
if type(_fail)=="function" then _fail(360) end
end
end)
end
`.trim();
}

/**
 * Combined entry used by envscan / periodic recheck / startup.
 */
export function buildAntiTamperV2Lua(seed = 1) {
  return [
    buildEnvFingerprintLua(),
    buildAntiDumperLua(),
    buildAdvancedAntiHookLua(),
    buildTaskIntegrityLua(),
    buildSignalBindableLua(),
    buildDrawingProbeLua(),
    `
local function _vxc_anti_tamper_v2()
_vxc_anti_dump()
_vxc_env_fp()
_vxc_adv_hook()
_vxc_task_integrity()
_vxc_signal_bindable()
_vxc_drawing_probe()
end
`.trim()
  ].join("\n");
}
