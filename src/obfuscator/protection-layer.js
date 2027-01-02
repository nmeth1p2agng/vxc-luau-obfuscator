import { createHash } from "node:crypto";
import { buildAntiTamperV2Lua, ANTI_TAMPER_V2_VERSION } from "./anti-tamper-v2.js";

/**
 * VXC SHIELD — Luau runtime protection layer.
 *
 * Flow alignment (protect → encode → decode):
 *   Protection is no longer an outer wrapper around an already-decoded
 *   script. Source-level locks/watermark are injected before encode; the
 *   runtime prologue activates *inside* vx_run after payload decode so
 *   anti-dump, attestation and guards operate on post-decode VM state.
 *
 * Adds, on top of the existing VXC-WORD-INSN VM:
 *   1. encrypted at-rest payload (instruction words, sealed cells, opcode map
 *      and check lanes are packed into a binary blob, XOR-encrypted with a
 *      per-build key and encoded with a per-build permuted base64 alphabet)
 *   2. runtime builtin attestation (snapshot of the functions the VM relies
 *      on; any replacement mid-run is detected)
 *   3. optional anti-debug / exploit-surface detection
 *   4. optional PlaceId / UserId locks and game requirement
 *   5. short-lived decoder-buffer cleanup and one-shot VM payload cleanup
 *      (runs at end of unpack, still inside the decode session)
 *   6. per-build runtime symbol randomization and comment stripping
 *   7. optional watermark binding for leak tracing
 *   8. poisoned state + delayed auto-kick on tamper (anti delta-debug)
 *   9. Anti-Tamper V2/V3 probes (advanced AntiHook, task integrity,
 *      signal/BindableFunction, Drawing, env fingerprint) adapted from
 *      the public Roblox Anti-Tamper collections
 */

export const SHIELD_VERSION = "1.9.0";

const PRESETS = Object.freeze({
  light: Object.freeze({
    encryptTables: true,
    antiDump: true,
    antiDecompile: true,
    trapProtection: true,
    executorCheck: true,
    antiHook: true,
    antiDebug: false,
    antiTamperV2: false,
    randomizeNames: false,
    concealProtection: true,
    requireGame: false,
    autoKick: false,
    poisonOnTamper: false,
    deadCode: false
  }),
  standard: Object.freeze({
    encryptTables: true,
    antiDump: true,
    antiDecompile: true,
    trapProtection: true,
    executorCheck: true,
    antiHook: true,
    antiDebug: true,
    antiTamperV2: true,
    randomizeNames: true,
    concealProtection: true,
    requireGame: false,
    autoKick: false,
    poisonOnTamper: true,
    deadCode: true
  }),
  strict: Object.freeze({
    encryptTables: true,
    antiDump: true,
    antiDecompile: true,
    trapProtection: true,
    executorCheck: true,
    antiHook: true,
    antiDebug: true,
    antiTamperV2: true,
    randomizeNames: true,
    concealProtection: true,
    requireGame: true,
    autoKick: true,
    poisonOnTamper: true,
    deadCode: true
  })
});

const DEFAULT_PRESET = "standard";
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const RENAME_CANDIDATES = Object.freeze([
  "vxc_online_authorize", "vx_run", "check", "heartbeat", "periodic_recheck",
  "read_tok", "pull", "parse_block", "parse_stat", "parse_expr", "parse_explist",
  "parse_name", "parse_funcbody", "parse_prefix", "apply_suffix", "parse_args",
  "parse_table", "parse_ifexp", "parse_atom", "is_stop", "guard", "lvalue",
  "bin_op", "truthy", "newscope", "capture", "lookup", "assign_name", "declare",
  "prep_slot", "read_slot", "write_slot", "make_fn", "eval_call", "eval_method",
  "eval_multi", "eval_explist", "eval_expr", "eval_block", "eval_stat", "bind_func",
  "vcount", "RECHECK_EVERY", "loop_depth", "vararg_ok", "VXC_AUTH_URL",
  "VXC_AUTH_TICKET", "cache", "bxor", "u32", "SRT", "SBR", "SCT", "SELF", "NONE",
  "PREC", "MH", "CH", "Z", "H", "C", "W", "M", "R", "D", "E", "K", "B", "G", "P",
  "U", "pc", "sem", "arg", "txt", "nsem", "narg", "ntxt",
  "mark", "maybeFail", "forceKick", "_poison", "_preason", "_pticks",
  "timing", "nancheck", "guidcheck", "envlog", "envscan",
  "_map", "_chunks", "_ci", "_cur", "_cn", "_acc", "_bits",
  "_n", "_v", "_d", "_x", "_p", "_rb", "_tl", "_tag", "_tb", "_S",
  "_armed", "_tok_n", "_check_n", "_wipe", "_run",
  "_vxc_at_ref", "_vxc_at_bind", "_vxc_at_verify", "_vxc_executorcheck", "_vxc_executor_check",
  "_vxc_modules_check", "_vxc_v2c_check", "_vxc_parsing", "_vxc_soft",
  "_vxc_corrupt", "_vxc_mark", "_vxc_lock", "coreOk", "v2Ok",
  "opcodeCheck", "payloadCheck", "runtimeCheck", "instructionCheck"
]);

function toIntList(value, name) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) {
    throw new TypeError(`${name} must be an array of integers.`);
  }
  if (value.length > 64) {
    throw new TypeError(`${name} supports at most 64 entries.`);
  }
  return value.map((item, index) => {
    if (!Number.isSafeInteger(item) || item < 0) {
      throw new TypeError(`${name}[${index}] must be a non-negative integer.`);
    }
    return item;
  });
}

export function normalizeProtection(input) {
  if (input === undefined || input === null || input === false) {
    return { enabled: false };
  }

  let raw;
  if (input === true) {
    raw = {};
  } else if (typeof input === "object" && !Array.isArray(input)) {
    raw = input;
  } else {
    throw new TypeError("Invalid protection configuration.");
  }

  const presetName = raw.preset === undefined ? DEFAULT_PRESET : raw.preset;
  const preset = PRESETS[presetName];
  if (!preset) {
    throw new TypeError(`Unknown protection preset: ${presetName}`);
  }

  const pick = (key) =>
    raw[key] === undefined ? preset[key] : Boolean(raw[key]);

  let watermark = null;
  if (raw.watermark !== undefined && raw.watermark !== null) {
    if (
      typeof raw.watermark !== "string" ||
      raw.watermark.length === 0 ||
      raw.watermark.length > 64
    ) {
      throw new TypeError("Protection watermark must be a 1-64 character string.");
    }
    watermark = raw.watermark;
  }

  let key = "";
  if (raw.key !== undefined && raw.key !== null) {
    if (typeof raw.key !== "string" || raw.key.length > 128) {
      throw new TypeError("Protection key must be a string of at most 128 characters.");
    }
    key = raw.key;
  }

  let kickMessage = "Client integrity";
  if (raw.kickMessage !== undefined && raw.kickMessage !== null) {
    if (typeof raw.kickMessage !== "string" || raw.kickMessage.length > 128) {
      throw new TypeError("Protection kickMessage must be a string of at most 128 characters.");
    }
    kickMessage = raw.kickMessage;
  }

  return {
    enabled: true,
    preset: presetName,
    encryptTables: pick("encryptTables"),
    antiDump: pick("antiDump"),
    antiDecompile: pick("antiDecompile"),
    trapProtection: pick("trapProtection"),
    executorCheck: pick("executorCheck"),
    antiHook: pick("antiHook"),
    antiDebug: pick("antiDebug"),
    antiTamperV2: pick("antiTamperV2"),
    randomizeNames: pick("randomizeNames"),
    concealProtection: pick("concealProtection"),
    requireGame: pick("requireGame"),
    autoKick: pick("autoKick"),
    poisonOnTamper: pick("poisonOnTamper"),
    deadCode: pick("deadCode"),
    lockPlace: toIntList(raw.lockPlace, "lockPlace"),
    lockUser: toIntList(raw.lockUser, "lockUser"),
    watermark,
    key,
    kickMessage
  };
}

/* ------------------------------------------------------------------ */
/* binary payload packing                                             */
/* ------------------------------------------------------------------ */

function makeRng(seed) {
  let state = seed >>> 0;
  if (state === 0) state = 1;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
}

function shuffleAlphabet(key) {
  const chars = ALPHABET.split("");
  const rng = makeRng(key);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = rng() % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

function encodeBase64(bytes, alphabet) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += alphabet[(triple >> 18) & 63];
    out += alphabet[(triple >> 12) & 63];
    if (i + 1 < bytes.length) out += alphabet[(triple >> 6) & 63];
    if (i + 2 < bytes.length) out += alphabet[triple & 63];
  }
  return out;
}

function packProgram(program, tag) {
  const parts = [];

  const u8 = (value) => parts.push(Buffer.from([value & 0xff]));
  const u16 = (value) => {
    const buffer = Buffer.alloc(2);
    buffer.writeUInt16LE(value & 0xffff);
    parts.push(buffer);
  };
  const u32 = (value) => {
    const buffer = Buffer.alloc(4);
    buffer.writeUInt32LE(value >>> 0);
    parts.push(buffer);
  };

  u32(program.salt);
  u32(program.header);
  u32(program.opcodeCheck);
  u32(program.chainCheck);
  u32((program.chainCheck2 >>> 0) || 0);
  u32(program.fingerprint >>> 0);
  u32((program.payloadTag >>> 0) || 0);

  u32(program.words.length);
  for (const word of program.words) {
    const buffer = Buffer.alloc(6);
    let value = word;
    for (let i = 0; i < 6; i++) {
      buffer[i] = value % 256;
      value = Math.floor(value / 256);
    }
    parts.push(buffer);
  }

  for (const check of program.wordChecks) u32(check);

  u32(program.cells.length);
  for (const cell of program.cells) {
    u32(cell.length);
    parts.push(Buffer.from(cell));
  }

  for (const check of program.cellChecks) u32(check);

  u8(program.blockSize);
  u32(program.blockChecks.length);
  for (const check of program.blockChecks) u32(check);

  const mapKeys = Object.keys(program.map)
    .map(Number)
    .sort((a, b) => a - b);

  u8(mapKeys.length);
  for (const key of mapKeys) {
    u16(key);
    u8(program.map[key]);
  }

  const tagBytes = Buffer.from(tag || "", "utf8");
  u16(tagBytes.length);
  parts.push(tagBytes);

  return Buffer.concat(parts);
}

export function computeWatermarkTag(watermark) {
  if (typeof watermark !== "string" || watermark.length === 0) return "";
  return createHash("sha256")
    .update(`vxc-wm:${watermark}`, "utf8")
    .digest("hex")
    .slice(0, 16);
}

export function buildShieldPayload(program, config, { sourceIntegrity }) {
  const tag = config.watermark ? computeWatermarkTag(config.watermark) : "";
  const seed = createHash("sha256")
    .update(
      `vxc-shield:${program.salt}:${config.key}:${tag}:${sourceIntegrity}`,
      "utf8"
    )
    .digest();
  const key = seed.readUInt32BE(0) || 1;

  const packed = packProgram(program, tag);
  const rng = makeRng(key);
  const encrypted = Buffer.alloc(packed.length);
  for (let i = 0; i < packed.length; i++) {
    const stream = rng();
    encrypted[i] = packed[i] ^ (stream % 256);
  }

  const alphabet = shuffleAlphabet(key);
  const blob = encodeBase64(encrypted, alphabet);

  return { key, alphabet, blob, tag };
}

/* ------------------------------------------------------------------ */
/* Lua emitters                                                       */
/* ------------------------------------------------------------------ */

export function buildPayloadLua({ key, alphabet, blob, argNone, antiDump = true }) {
  return `do
local _K1=${key}
local _A="${alphabet}"
local _B="${blob}"
local _map={}
for i=1,#_A do _map[string.byte(_A,i)]=i-1 end
local _ks=_K1
-- Match JavaScript Math.imul(... ) >>> 0 exactly. A direct Luau
-- multiplication can exceed the exact-integer range of a double and
-- silently corrupt the decrypted payload on Roblox.
local function _next32(_s)
local _lo=_s%65536
local _hi=math.floor(_s/65536)
local _low=_lo*1664525+1013904223
local _carry=math.floor(_low/65536)
local _high=(_hi*1664525+_carry)%65536
return _high*65536+(_low%65536)
end
local _chunks={}
local _ci=0
local _cur={}
local _cn=0
local _acc,_bits=0,0
local _n=#_B
for i=1,_n do
local _v=_map[string.byte(_B,i)]
if _v~=nil then
_acc=_acc*64+_v
_bits=_bits+6
if _bits>=8 then
_bits=_bits-8
local _d=2^_bits
local _b=math.floor(_acc/_d)
_acc=_acc-_b*_d
_ks=_next32(_ks)
local _x=bxor(_b,_ks%256)
_cn=_cn+1
_cur[_cn]=string.char(_x)
if _cn>=1024 then
_ci=_ci+1
_chunks[_ci]=table.concat(_cur)
_cur={}
_cn=0
end
end
end
end
if _cn>0 then
_ci=_ci+1
_chunks[_ci]=table.concat(_cur)
end
local _S=table.concat(_chunks)
local _p=1
local function _rb(_m)
local _v=0
for _i=0,_m-1 do
_v=_v+string.byte(_S,_p)*2^(8*_i)
_p=_p+1
end
return _v
end
Z=_rb(4)
H=_rb(4)
MH=_rb(4)
CH=_rb(4)
CH2=_rb(4)
PF=_rb(4)
PT=_rb(4)
local _nw=_rb(4)
W={}
R={}
for i=1,_nw do W[i]=_rb(6) end
for i=1,_nw do R[i]=_rb(4) end
local _nc=_rb(4)
C={}
D={}
for i=1,_nc do
local _len=_rb(4)
local _t={}
for j=1,_len do _t[j]=_rb(1) end
C[i]=_t
end
for i=1,_nc do D[i]=_rb(4) end
QB=_rb(1)
local _nq=_rb(4)
Q={}
for i=1,_nq do Q[i]=_rb(4) end
local _nm=_rb(1)
M={}
for i=1,_nm do
local _pop=_rb(2)
local _sem=_rb(1)
M[_pop]=_sem
end
local _tl=_rb(2)
local _tag=""
if _tl>0 then
local _tb={}
for i=1,_tl do _tb[i]=string.char(_rb(1)) end
_tag=table.concat(_tb)
end
NONE=${argNone}
${antiDump ? `-- Drop transient plaintext and decoder references after unpacking.
for i=1,#_chunks do _chunks[i]=nil end
for k in pairs(_map) do _map[k]=nil end
for i=1,#_cur do _cur[i]=nil end
_S=""
_B=""
_A=""
_ks=0
_acc,_bits,_p,_n=0,0,0,0
_tag=""
` : ""}end`;
}

function luaStringLiteral(value) {
  return (
    '"' +
    String(value)
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
      .replace(/\r/g, "\\r")
      .replace(/\n/g, "\\n") +
    '"'
  );
}

/**
 * Independent VXC trap/canary layer. This is a local integrity tripwire,
 * not an anti-analysis guarantee and not a substitute for payload MACs.
 * The expected digest is generated at build time and checked in fixed order.
 */
export function getTrapProtectionNames(seed = 1) {
  const base = (Number(seed) >>> 0) || 1;
  let state = base ^ 0x6d2b79f5;
  const next = () => {
    state = (Math.imul(state ^ (state >>> 15), 1 | state) + 0x6d2b79f5) >>> 0;
    state ^= state + Math.imul(state ^ (state >>> 7), 61 | state);
    return (state ^ (state >>> 14)) >>> 0;
  };
  const ids = Array.from({ length: 8 }, () => `_q${next().toString(36)}`);
  return {
    check: ids[0], data: ids[1], expected: ids[2], seed: ids[3],
    probe: ids[4], probeRef: ids[5], hash: ids[6], value: ids[7]
  };
}

/**
 * Local integrity tripwire. This is not an anti-analysis guarantee
 * and does not replace payload authentication.
 */
export function buildTrapProtectionLua(seed = 1) {
  const base = (Number(seed) >>> 0) || 1;
  const n = getTrapProtectionNames(base);
  const values = Array.from({ length: 6 }, (_, i) =>
    (Math.imul(base ^ (0x45d9f3b + i * 0x1021), 0x27d4eb2d) >>> 0) % 65521
  );
  let digest = (base + 0x71a92) % 4294967296;
  for (let i = 0; i < values.length; i++) {
    digest = (digest * 33 + values[i] + i + 1) % 4294967296;
  }
  const expectedProbe = ((base % 997) * 17 + 29) % 65521;
  return `local ${n.check}
 do
 local ${n.data}={${values.join(",")}}
 local ${n.expected}=${digest}
 local ${n.seed}=${base}
 local function ${n.probe}(x) return (x*17+29)%65521 end
 local ${n.probeRef}=${n.probe}
 ${n.check}=function()
 if type(${n.data})~="table" or #${n.data}~=6 then return false end
 local ${n.hash}=(${n.seed}%4294967296+0x71a92)%4294967296
 for i=1,6 do
 local ${n.value}=${n.data}[i]
 if type(${n.value})~="number" or ${n.value}%1~=0 then return false end
 ${n.hash}=(${n.hash}*33+${n.value}+i)%4294967296
 end
 if ${n.hash}~=${n.expected} then return false end
 if ${n.probe}~=${n.probeRef} or ${n.probe}(${n.seed}%997)~=${expectedProbe} then return false end
 return true
 end
 end`;
}

export function buildPrologueLua(config, errorPrefix) {
  if (!config.enabled) return "";

  const placeList = config.lockPlace.join(",");
  const userList = config.lockUser.join(",");
  const poison = Boolean(config.poisonOnTamper);
  const autoKick = Boolean(config.autoKick);
  const kickMsg = luaStringLiteral(config.kickMessage || "Client integrity");

  const parts = [];
  parts.push(`local _vxc_mark,_vxc_maybeFail,_vxc_forceKick,_vxc_soft
local _vxc_guard,_vxc_dbg,_vxc_timing,_vxc_nancheck,_vxc_guidcheck,_vxc_envlog,_vxc_envscan,_vxc_lock
local _vxc_executorcheck,_vxc_executor_check,_vxc_anti_tamper_v2
local _vxc_corrupt
local _vxc_at_ref=nil
local function _vxc_at_bind()
_vxc_at_ref=_vxc_corrupt
end
local function _vxc_at_verify()
return type(_vxc_at_ref)=="function" and _vxc_corrupt==_vxc_at_ref
end`);
  parts.push(`do`);
  parts.push(`local _pfx="${errorPrefix}"`);

  // Consistent failure mode:
  //   poisonOnTamper → silent corruption only (no oracle, no descriptive error)
  //   autoKick       → optional delayed kick after silent corrupt
  // No isPoisoned() API (was an attacker oracle).
  parts.push(`local _poison=false`);
  parts.push(`local _preason=0`);
  if (autoKick) parts.push(`local _pticks=0`);
  if (autoKick) {
    parts.push(`local function _forceKick()
pcall(function()
local _g=game
if _g==nil then return end
local _ok,_pl=pcall(function() return _g:GetService("Players") end)
if not _ok or _pl==nil then return end
local _lp=_pl.LocalPlayer
if _lp then _lp:Kick(${kickMsg}) end
end)
end`);
  }
  parts.push(`local function _mark(_c)
_poison=true
_preason=type(_c)=="number" and _c or 1
end`);
  if (autoKick) {
    parts.push(`local function _maybeFail()
if not _poison then return end
_pticks=_pticks+1
if _pticks>5 and (_pticks>20 or math.random()<0.2) then _forceKick() end
end`);
    parts.push(`_vxc_maybeFail=_maybeFail`);
    parts.push(`_vxc_forceKick=_forceKick`);
  }
  parts.push(`_vxc_mark=_mark`);
  parts.push(`_vxc_soft=${poison ? "true" : "false"}`);

  if (poison) {
    parts.push(`local function _fail(_c)
if not _vxc_at_verify() then error("integrity",0) end
_mark(type(_c)=="number" and _c or (type(_c)=="string" and #_c or 1))
if type(_vxc_corrupt)=="function" then pcall(_vxc_corrupt) end
${autoKick ? "_maybeFail()" : ""}
end`);
  } else {
    parts.push(`local function _fail(_c)
if not _vxc_at_verify() then error("integrity",0) end
_mark(type(_c)=="number" and _c or (type(_c)=="string" and #_c or 1))
if type(_vxc_corrupt)=="function" then pcall(_vxc_corrupt) end
${autoKick ? "_maybeFail()" : ""}
error(_pfx..tostring(_c),0)
end`);
  }

  if (config.antiHook) {
    parts.push(`local _s={
pcall=pcall,error=error,type=type,pairs=pairs,ipairs=ipairs,next=next,select=select,
tostring=tostring,tonumber=tonumber,setmetatable=setmetatable,getmetatable=getmetatable,
rawget=rawget,rawset=rawset,rawlen=rawlen,rawequal=rawequal,
schar=string.char,sbyte=string.byte,ssub=string.sub,slen=string.len,sfind=string.find,
sgsub=string.gsub,sformat=string.format,
tconcat=table.concat,tinsert=table.insert,tremove=table.remove,tsort=table.sort,
tunpack=(table.unpack or unpack),
mfloor=math.floor,mabs=math.abs,mmin=math.min,mmax=math.max,
mrandom=math.random,mrandseed=math.randomseed,
print=print,warn=warn
}`);
    parts.push(`local function _guard()
if pcall~=_s.pcall or error~=_s.error or type~=_s.type or pairs~=_s.pairs or ipairs~=_s.ipairs or next~=_s.next or select~=_s.select then _fail(11) end
if tostring~=_s.tostring or tonumber~=_s.tonumber or setmetatable~=_s.setmetatable or getmetatable~=_s.getmetatable then _fail(12) end
if rawget~=_s.rawget or rawset~=_s.rawset or rawlen~=_s.rawlen or rawequal~=_s.rawequal then _fail(13) end
if string.char~=_s.schar or string.byte~=_s.sbyte or string.sub~=_s.ssub or string.len~=_s.slen then _fail(14) end
if string.find~=_s.sfind or string.gsub~=_s.sgsub or string.format~=_s.sformat then _fail(15) end
if table.concat~=_s.tconcat or table.insert~=_s.tinsert or table.remove~=_s.tremove or table.sort~=_s.tsort then _fail(16) end
if (table.unpack or unpack)~=_s.tunpack then _fail(17) end
if math.floor~=_s.mfloor or math.abs~=_s.mabs or math.min~=_s.mmin or math.max~=_s.mmax then _fail(18) end
if math.random~=_s.mrandom then _fail(19) end
if print~=_s.print or warn~=_s.warn then _fail(20) end
-- Portable runtime-semantic canaries adapted from the reference AntiHook
-- collection. These validate ordinary Lua table semantics without relying on
-- executor-only APIs, debug.info, buffer, task, or Roblox-version-specific APIs.
local _probe={alpha=17,beta=29}
if _s.rawget(_probe,"alpha")~=17 or _s.rawget(_probe,"missing")~=nil then _fail(21) end
local _seen,_sum=0,0
for _k,_v in _s.next,_probe do
_seen=_seen+1
_sum=_sum+_v
end
if _seen~=2 or _sum~=46 then _fail(22) end
local _proxy=setmetatable({real=11},{__index={real=22,ghost=33}})
if _s.rawget(_proxy,"real")~=11 or _s.rawget(_proxy,"ghost")~=nil or _proxy.ghost~=33 then _fail(23) end
if not _s.rawequal(_probe,_probe) or _s.rawequal(_probe,{alpha=17,beta=29}) then _fail(24) end
if _s.select("#",nil,nil)~=2 then _fail(25) end
end`);
    parts.push(`_vxc_guard=_guard`);
  }

  if (config.executorCheck) {
    // Environment / hook-dump / sandbox detection. Uses its own closure-local
    // snapshot of core primitives (rawget/rawset/getmetatable/...) so it does
    // not rely on _guard's snapshot even if antiHook is disabled.
    parts.push(`local _es={
rawget=rawget,rawset=rawset,rawequal=rawequal,type=type,pcall=pcall,error=error,
getmetatable=getmetatable,schar=string.char,sbyte=string.byte,tconcat=table.concat,
mfloor=math.floor,mabs=math.abs
}
local function _executorcheck()
if _es.type(_es.rawget)~="function" or _es.type(_es.rawset)~="function" then _fail(100) end
if _es.type(math)~="table" or _es.type(string)~="table" or _es.type(table)~="table" then _fail(101) end
if _es.mfloor(1.9)~=1 or _es.mabs(-1)~=1 then _fail(102) end
if _es.sbyte("Z")~=90 or _es.schar(90)~="Z" then _fail(103) end
local _ct={}
_es.rawset(_ct,"integrity",0xdead)
if _es.rawget(_ct,"integrity")~=0xdead then _fail(104) end
if _es.getmetatable(table)~=nil or _es.getmetatable(string)~=nil then _fail(105) end
if _es.tconcat({"L","M"})~="LM" then _fail(106) end
if type(getfenv)=="function" then
local _okEnv,_env=_es.pcall(getfenv,0)
if _okEnv and type(_env)=="table" and _es.getmetatable(_env)~=nil then
local _mt=_es.getmetatable(_env)
if type(_mt)=="table" and _mt.__index~=nil then _fail(107) end
end
end
-- If error() itself has been hooked to swallow errors, _fail (which calls
-- error internally) cannot be trusted to stop execution either -- hang
-- rather than silently continue under a neutered error().
local _errCaught=_es.pcall(_es.error,"\\0",0)
if _errCaught then while true do end end
local _canary=77
if _canary~=_canary or _canary*0~=0 or _canary<0 then _fail(108) end
if typeof and typeof(game)=="Instance" and game.GetService then
if type(game)=="table" then _fail(109) end
local _okMt,_mt2=_es.pcall(_es.getmetatable,game)
if _okMt and type(_mt2)=="table" then _fail(110) end
local _okJob,_jobId=_es.pcall(function() return game.JobId end)
if _okJob and _jobId=="00000000-0000-0000-0000-000000000000" then _fail(111) end
local _okPl,_plId=_es.pcall(function() return game.PlaceId end)
if _okPl and (_plId==8916037983 or (game.GameId and game.GameId==8916037983)) then _fail(112) end
local _okPlyrs,_plyrs=_es.pcall(function() return game:GetService("Players") end)
if _okPlyrs and _plyrs then
local _okLp,_lp=_es.pcall(function() return _plyrs.LocalPlayer end)
if _okLp and _lp then
local _okUid,_uid=_es.pcall(function() return _lp.UserId end)
local _okName,_uName=_es.pcall(function() return _lp.Name end)
if (_okUid and _uid==123456789) or (_okName and _uName=="vole7vin") then _fail(113) end
end
end
local _okWs,_ws=_es.pcall(function() return game:GetService("Workspace") end)
if _okWs and _ws then
local _okRoot,_isRoot=_es.pcall(function() return _ws:IsA("WorldRoot") end)
if _okRoot and _isRoot==false then _fail(114) end
end
end
end
_vxc_executorcheck=_executorcheck
_vxc_executor_check=_executorcheck`);
  }

  if (config.antiDebug) {
    // --- Debug surface ---
    parts.push(`local function _dbg()
local _d
do
local ok,v=pcall(function() return rawget(_G,"debug") end)
if ok then _d=v end
if _d==nil then
ok,v=pcall(function() return debug end)
if ok then _d=v end
end
end
if type(_d)=="table" then
-- Executor-managed debug hooks are not reliable tamper indicators.
-- Do not fail merely because gethook reports an installed hook.
-- Inspection API presence is also not proof of tampering.
-- Deliberately do not inspect getconstants/getproto/getupvalue/getinfo/getlocal.
end
-- Executor environment helpers are not proof of debugging or tampering.
-- In particular, getgenv/getrenv are also used by the VM environment resolver.
end
_vxc_dbg=_dbg`);

    // --- Timing check (debugger step-through slows tight loops) ---
    // Threshold is intentionally lenient to avoid phone false-positives.
    parts.push(`local function _timing()
local t0=0
pcall(function() t0=os.clock() end)
local x=0
for i=1,25000 do x=x+i end
local t1=0
pcall(function() t1=os.clock() end)
local dt=t1-t0
if dt~=dt then _fail(51) end
if dt<0 then _fail(52) end
-- Scheduler stalls vary by device and executor; timing alone must not stop execution.
if x~=(25000*25001)/2 then _fail(54) end
end
_vxc_timing=_timing`);

    // --- NaN / IEEE integrity ---
    parts.push(`local function _nancheck()
-- Probe arithmetic only when the runtime supports the operation. Some
-- Luau/executor builds raise on edge-case math instead of returning IEEE NaN.
local okn,n=pcall(function() return 0/0 end)
if okn and n==n then _fail(61) end
local okp,p=pcall(function() return 1/0 end)
local okq,q=pcall(function() return -1/0 end)
if okp and okq then
if p==q then _fail(63) end
if p<=0 or q>=0 then _fail(64) end
end
local oka,a=pcall(tonumber,"nan")
if oka and a~=nil and a==a then _fail(65) end
local oks,s=pcall(math.sqrt,-1)
if oks and type(s)=="number" and s==s then _fail(66) end
end
_vxc_nancheck=_nancheck`);

    // --- GUID / RNG entropy ---
    parts.push(`local function _guidcheck()
-- Randomness quality is not an integrity signal: executor startup seeding
-- differs across clients. Only validate the optional GUID API when available.
-- Optional HttpService GUID when game is present
pcall(function()
local g=game
if g==nil then return end
local ok,http=pcall(function() return g:GetService("HttpService") end)
if not ok or http==nil or type(http.GenerateGUID)~="function" then return end
local g1=http:GenerateGUID(false)
local g2=http:GenerateGUID(false)
if type(g1)~="string" or type(g2)~="string" then _fail(74) return end
if g1==g2 then _fail(75) end
if #g1<8 or #g2<8 then _fail(76) end
end)
end
_vxc_guidcheck=_guidcheck`);

    // --- Anti env-log / spy / remote logger ---
    parts.push(`local function _envlog()
-- print/warn and LogService availability vary by executor. Their absence is
-- not evidence of tampering and must not stop user code or GUI initialization.
-- LogService sink (best-effort; absence is fine)
pcall(function()
local g=game
if g==nil then return end
local ok,ls=pcall(function() return g:GetService("LogService") end)
if not ok or ls==nil then return end
-- if MessageOut has abnormal connection count from external spies, hard to count
-- reliably; instead ensure tostring(LogService) still looks native-ish
local ts=tostring(ls)
if type(ts)~="string" then _fail(84) end
end)
end
_vxc_envlog=_envlog`);

    // Combined env scan used by periodic recheck
    parts.push(`local function _envscan()
_dbg()
_timing()
_nancheck()
_guidcheck()
_envlog()
if type(_vxc_anti_tamper_v2)=="function" then pcall(_vxc_anti_tamper_v2) end
end
_vxc_envscan=_envscan`);
  }

  // Anti-Tamper V2/V3: advanced probes from the public Roblox Anti-Tamper
  // collections (AntiHook advanced, task integrity, signal/BindableFunction,
  // Drawing, env fingerprint). Soft-fail via _vxc_mark / _fail.
  if (config.antiTamperV2) {
    parts.push(buildAntiTamperV2Lua(1));
    parts.push(`_vxc_anti_tamper_v2=_vxc_anti_tamper_v2`);
    // If antiDebug is off, still expose a minimal envscan that runs AT-V2.
    if (!config.antiDebug) {
      parts.push(`local function _envscan()
if type(_vxc_anti_tamper_v2)=="function" then pcall(_vxc_anti_tamper_v2) end
end
_vxc_envscan=_envscan`);
    }
  }

  const hasLocks = config.lockPlace.length > 0 || config.lockUser.length > 0;
  if (hasLocks || config.requireGame) {
    parts.push(`local _lp={${placeList}}`);
    parts.push(`local _lu={${userList}}`);
    parts.push(`local function _lock(_g)
if ${config.requireGame ? "true" : "false"} and _g==nil then _fail(30) end
if #_lp>0 then
if _g==nil then _fail(31) end
local _ok,_pid=pcall(function() return _g.PlaceId end)
if not _ok or _pid==nil then _fail(32) end
local _hit=false
for i=1,#_lp do if _lp[i]==_pid then _hit=true break end end
if not _hit then _fail(33) end
end
if #_lu>0 then
if _g==nil then _fail(34) end
local _ok,_uid=pcall(function()
local _pl=_g:GetService("Players")
local _lpl=_pl and _pl.LocalPlayer
return _lpl and _lpl.UserId
end)
if not _ok or _uid==nil then _fail(35) end
local _hit=false
for i=1,#_lu do if _lu[i]==_uid then _hit=true break end end
if not _hit then _fail(36) end
end
end`);
    parts.push(`_vxc_lock=_lock`);
  }

  parts.push(`end`);
  return parts.join("\n");
}

/* ------------------------------------------------------------------ */
/* source-level transforms                                            */
/* ------------------------------------------------------------------ */

/**
 * Token-aware Lua source transform. Skips strings, long strings and
 * comments so identifiers inside them are never touched.
 */
export function transformLua(source, { rename = null, stripComments = false } = {}) {
  const out = [];
  const n = source.length;
  let i = 0;
  let prev = "";
  let prev2 = "";

  const isIdentStart = (c) => /[A-Za-z_]/.test(c);
  const isIdentChar = (c) => /[A-Za-z0-9_]/.test(c);

  while (i < n) {
    const ch = source[i];

    if (ch === "-" && source[i + 1] === "-") {
      let j = i + 2;
      if (source[j] === "[") {
        let eq = 0;
        let k = j + 1;
        while (source[k] === "=") { eq++; k++; }
        if (source[k] === "[") {
          const close = "]" + "=".repeat(eq) + "]";
          const end = source.indexOf(close, k + 1);
          const stop = end === -1 ? n : end + close.length;
          if (!stripComments) out.push(source.slice(i, stop));
          i = stop;
          continue;
        }
      }
      let end = source.indexOf("\n", i);
      if (end === -1) end = n;
      if (!stripComments) out.push(source.slice(i, end));
      i = end;
      continue;
    }

    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < n) {
        if (source[j] === "\\") { j += 2; continue; }
        if (source[j] === ch) { j++; break; }
        j++;
      }
      out.push(source.slice(i, j));
      prev2 = prev;
      prev = ch;
      i = j;
      continue;
    }

    if (ch === "[") {
      let eq = 0;
      let k = i + 1;
      while (source[k] === "=") { eq++; k++; }
      if (source[k] === "[") {
        const close = "]" + "=".repeat(eq) + "]";
        const end = source.indexOf(close, k + 1);
        const stop = end === -1 ? n : end + close.length;
        out.push(source.slice(i, stop));
        prev2 = prev;
        prev = "]";
        i = stop;
        continue;
      }
    }

    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < n && isIdentChar(source[j])) j++;
      const word = source.slice(i, j);
      const isField = (prev === "." && prev2 !== ".") || prev === ":";
      let emitted = word;
      if (!isField && rename && rename.has(word)) {
        emitted = rename.get(word);
      }
      out.push(emitted);
      prev2 = prev;
      prev = "a";
      i = j;
      continue;
    }

    out.push(ch);
    if (!/\s/.test(ch)) {
      prev2 = prev;
      prev = ch;
    }
    i++;
  }

  return out.join("");
}

export function buildRenameMap(source, seed) {
  const rng = makeRng(seed || 1);
  const used = new Set();
  const mapping = new Map();
  for (const name of RENAME_CANDIDATES) {
    if (!source.includes(name)) continue;
    let replacement;
    let attempts = 0;
    do {
      replacement = "_" + (rng() % 0xffffff).toString(36);
      attempts++;
    } while ((used.has(replacement) || source.includes(replacement)) && attempts < 32);
    used.add(replacement);
    mapping.set(name, replacement);
  }
  return mapping;
}

function decodeBlobBytes(key, alphabet, blob) {
  const lookup = new Map();
  for (let i = 0; i < alphabet.length; i++) lookup.set(alphabet[i], i);

  const bytes = [];
  let acc = 0;
  let bits = 0;
  for (const ch of blob) {
    const value = lookup.get(ch);
    if (value === undefined) continue;
    acc = acc * 64 + value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      const divisor = 2 ** bits;
      const byte = Math.floor(acc / divisor);
      acc -= byte * divisor;
      bytes.push(byte);
    }
  }

  let stream = key >>> 0;
  const plain = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    stream = (Math.imul(stream, 1664525) + 1013904223) >>> 0;
    plain[i] = bytes[i] ^ (stream % 256);
  }
  return plain;
}

/**
 * Parse the packed payload blob. Field order MUST match buildPayloadLua()
 * in this file: header -> word count -> words -> wordChecks -> cell count
 * -> cells -> cellChecks -> map -> tag.
 */
export function parseShieldPayload(buffer) {
  let p = 0;
  const need = (n) => {
    if (p + n > buffer.length) {
      throw new Error("Shield payload is truncated.");
    }
  };
  const u8 = () => { need(1); return buffer[p++]; };
  const u16 = () => { need(2); const v = buffer.readUInt16LE(p); p += 2; return v; };
  const u32 = () => { need(4); const v = buffer.readUInt32LE(p); p += 4; return v; };

  const salt = u32();
  const header = u32();
  const opcodeCheck = u32();
  const chainCheck = u32();
  const chainCheck2 = u32();
  const fingerprint = u32();
  const payloadTag = u32();

  const wordCount = u32();
  const words = [];
  for (let i = 0; i < wordCount; i++) {
    need(6);
    const word = buffer.readUIntLE(p, 6);
    p += 6;
    if (!Number.isSafeInteger(word)) {
      throw new Error("Shield word exceeds safe integer range.");
    }
    words.push(word);
  }

  const wordChecks = [];
  for (let i = 0; i < wordCount; i++) wordChecks.push(u32());

  const cellCount = u32();
  const cells = [];
  for (let i = 0; i < cellCount; i++) {
    const length = u32();
    need(length);
    cells.push(Array.from(buffer.subarray(p, p + length)));
    p += length;
  }

  const cellChecks = [];
  for (let i = 0; i < cellCount; i++) cellChecks.push(u32());

  const blockSize = u8();
  const blockCount = u32();
  const blockChecks = [];
  for (let i = 0; i < blockCount; i++) blockChecks.push(u32());

  const mapCount = u8();
  const map = {};
  for (let i = 0; i < mapCount; i++) {
    const key = u16();
    map[key] = u8();
  }

  const tagLength = u16();
  need(tagLength);
  const tag = buffer.subarray(p, p + tagLength).toString("utf8");
  p += tagLength;

  return {
    salt,
    header,
    opcodeCheck,
    chainCheck,
    chainCheck2,
    fingerprint,
    payloadTag,
    wordCount,
    words,
    wordChecks,
    cellCount,
    cells,
    cellChecks,
    blockSize,
    blockChecks,
    map,
    tag,
    bytesConsumed: p,
    trailingBytes: buffer.length - p
  };
}

/**
 * Recover the packed payload and watermark tag from an exported script
 * without running it. Useful for leak tracing and build verification.
 */
export function decodeShieldSource(luauSource) {
  if (typeof luauSource !== "string") {
    throw new TypeError("Source must be a string.");
  }

  const keyMatch = luauSource.match(/local _K1=(\d+)/);
  const alphabetMatch = luauSource.match(/local _A="([^"]+)"/);
  const blobMatch = luauSource.match(/local _B="([^"]+)"/);
  if (!keyMatch || !alphabetMatch || !blobMatch) {
    return { protected: false };
  }

  const key = Number(keyMatch[1]);
  const alphabet = alphabetMatch[1];
  const blob = blobMatch[1];
  const plain = decodeBlobBytes(key, alphabet, blob);
  const payload = parseShieldPayload(plain);

  return {
    protected: true,
    key,
    blobBytes: plain.length,
    payload
  };
}

export function extractShieldMeta(luauSource) {
  const decoded = decodeShieldSource(luauSource);
  if (!decoded.protected) return { protected: false };
  const payload = decoded.payload;
  return {
    protected: true,
    key: decoded.key,
    blobBytes: decoded.blobBytes,
    wordCount: payload.wordCount,
    cellCount: payload.cellCount,
    salt: payload.salt,
    watermarkTag: payload.tag || null
  };
}
