import { createHash } from "node:crypto";

/**
 * VXC SHIELD — Luau runtime protection layer.
 *
 * Adds, on top of the existing VXC-WORD-INSN VM:
 *   1. encrypted at-rest payload (instruction words, sealed cells, opcode map
 *      and check lanes are packed into a binary blob, XOR-encrypted with a
 *      per-build key and encoded with a per-build permuted base64 alphabet)
 *   2. runtime builtin attestation (snapshot of the functions the VM relies
 *      on; any replacement mid-run is detected)
 *   3. optional anti-debug / exploit-surface detection
 *   4. optional PlaceId / UserId locks and game requirement
 *   5. per-build runtime identifier randomization and comment stripping
 *   6. optional watermark binding for leak tracing
 *   7. poisoned state + delayed auto-kick on tamper (anti delta-debug)
 */

export const SHIELD_VERSION = "1.4.0";

const PRESETS = Object.freeze({
  light: Object.freeze({
    encryptTables: true,
    antiHook: true,
    antiDebug: false,
    randomizeNames: false,
    requireGame: false,
    autoKick: false,
    poisonOnTamper: false
  }),
  standard: Object.freeze({
    encryptTables: true,
    antiHook: true,
    antiDebug: true,
    randomizeNames: true,
    requireGame: false,
    autoKick: false,
    poisonOnTamper: true
  }),
  strict: Object.freeze({
    encryptTables: true,
    antiHook: true,
    antiDebug: true,
    randomizeNames: true,
    requireGame: true,
    autoKick: true,
    poisonOnTamper: true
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
  "timing", "nancheck", "guidcheck", "envlog", "envscan"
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
    antiHook: pick("antiHook"),
    antiDebug: pick("antiDebug"),
    randomizeNames: pick("randomizeNames"),
    requireGame: pick("requireGame"),
    autoKick: pick("autoKick"),
    poisonOnTamper: pick("poisonOnTamper"),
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

export function buildPayloadLua({ key, alphabet, blob, argNone }) {
  return `do
local _K1=${key}
local _A="${alphabet}"
local _B="${blob}"
local _map={}
for i=1,#_A do _map[string.byte(_A,i)]=i-1 end
local _ks=_K1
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
_ks=(_ks*1664525+1013904223)%4294967296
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
end`;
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

export function buildPrologueLua(config, errorPrefix) {
  if (!config.enabled) return "";

  const placeList = config.lockPlace.join(",");
  const userList = config.lockUser.join(",");
  const poison = Boolean(config.poisonOnTamper);
  const autoKick = Boolean(config.autoKick);
  const kickMsg = luaStringLiteral(config.kickMessage || "Client integrity");

  const parts = [];
  parts.push(`local _P={}`);
  parts.push(`do`);
  parts.push(`local _pfx="${errorPrefix}"`);

  // Consistent failure mode:
  //   poisonOnTamper → silent corruption only (no oracle, no descriptive error)
  //   autoKick       → optional delayed kick after silent corrupt
  // No isPoisoned() API (was an attacker oracle).
  parts.push(`local _poison=false`);
  parts.push(`local _preason=0`);
  parts.push(`local _pticks=0`);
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
  parts.push(`local function _mark(_c)
_poison=true
_preason=type(_c)=="number" and _c or 1
end`);
  parts.push(`local function _maybeFail()
if not _poison then return end
_pticks=_pticks+1
if ${autoKick ? "true" : "false"} then
if _pticks>5 and (_pticks>20 or math.random()<0.2) then _forceKick() end
end
end`);
  parts.push(`_P.mark=_mark`);
  parts.push(`_P.maybeFail=_maybeFail`);
  if (autoKick) {
    parts.push(`_P.forceKick=_forceKick`);
  }
  parts.push(`_P.soft=${poison ? "true" : "false"}`);

  if (poison) {
    parts.push(`local function _fail(_c)
_mark(type(_c)=="number" and _c or (type(_c)=="string" and #_c or 1))
_maybeFail()
end`);
  } else {
    parts.push(`local function _fail(_c) error(_pfx..tostring(_c),0) end`);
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
end`);
    parts.push(`_P.guard=_guard`);
  }

  if (config.antiDebug) {
    // --- Debug surface ---
    parts.push(`local function _dbg()
local function _has(name)
local ok,v=pcall(function() return rawget(_G,name) end)
if ok and type(v)=="function" then return true end
ok,v=pcall(function()
if type(getfenv)=="function" then
local e=getfenv(0)
return e and e[name]
end
end)
return ok and type(v)=="function"
end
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
if type(_d.sethook)=="function" or type(_d.gethook)=="function" then _fail(21) end
if type(_d.getconstants)=="function" or type(_d.getproto)=="function" or type(_d.getupvalue)=="function" or type(_d.setupvalue)=="function" then _fail(22) end
if type(_d.getinfo)=="function" or type(_d.getlocal)=="function" or type(_d.setlocal)=="function" then _fail(23) end
if type(_d.traceback)=="function" then
local ok2,tb=pcall(_d.traceback)
if ok2 and type(tb)=="string" and #tb>4000 then _fail(29) end
end
end
if _has("hookfunction") or _has("replaceclosure") or _has("hookmetamethod") then _fail(24) end
if _has("getgenv") or _has("getrenv") or _has("getsenv") then _fail(25) end
if _has("getrawmetatable") or _has("setreadonly") or _has("make_writeable") then _fail(26) end
if _has("newcclosure") or _has("checkcaller") or _has("islclosure") or _has("iscclosure") then _fail(27) end
if _has("getinfo") or _has("getconstants") or _has("getproto") then _fail(28) end
end
_P.dbg=_dbg`);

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
-- ~0.08s is generous; only extreme slowdown (active stepping) trips this.
if dt>0.12 then _fail(53) end
if x~=(25000*25001)/2 then _fail(54) end
end
_P.timing=_timing`);

    // --- NaN / IEEE integrity ---
    parts.push(`local function _nancheck()
local n=0/0
if n==n then _fail(61) end
if not (n~=n) then _fail(62) end
local p=1/0
local q=-1/0
if p==q then _fail(63) end
if p<=0 or q>=0 then _fail(64) end
local a=tonumber("nan")
if a~=nil and a==a then _fail(65) end
-- hooked math that forces finite results
local s=math.sqrt(-1)
if s==s then _fail(66) end
end
_P.nancheck=_nancheck`);

    // --- GUID / RNG entropy ---
    parts.push(`local function _guidcheck()
local a=math.random()
local b=math.random()
local c=math.random()
if a==b and b==c then _fail(71) end
if a~=a or b~=b or c~=c then _fail(72) end
local seen={}
local dup=0
for i=1,12 do
local r=math.random(1,1000003)
if seen[r] then dup=dup+1 end
seen[r]=true
end
if dup>=8 then _fail(73) end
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
_P.guidcheck=_guidcheck`);

    // --- Anti env-log / spy / remote logger ---
    parts.push(`local function _envlog()
-- print/warn identity (also covered by guard when antiHook on)
if type(print)~="function" or type(warn)~="function" then _fail(81) end
-- common spy / logger globals used by dump tooling
local suspects={"rconsoleprint","rconsoleinfo","rconsolewarn","rconsoleerr",
"rconsolename","rconsoleclear","consoleprint","consolename",
"log","logger","Log","Logger","spy","Spy","remoteSpy","RemoteSpy",
"hookmetamethod","hookfunction","setclipboard","toclipboard",
"writefile","appendfile","makefolder","isfile","listfiles",
"Drawing","getgc","getupvalues","getconstants"}
for i=1,#suspects do
local name=suspects[i]
local ok,v=pcall(function() return rawget(_G,name) end)
if ok and v~=nil then _fail(82) end
ok,v=pcall(function()
if type(getfenv)=="function" then
local e=getfenv(0)
return e and e[name]
end
end)
if ok and v~=nil then _fail(83) end
end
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
_P.envlog=_envlog`);

    // Combined env scan used by periodic recheck
    parts.push(`local function _envscan()
_dbg()
_timing()
_nancheck()
_guidcheck()
_envlog()
end
_P.envscan=_envscan`);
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
    parts.push(`_P.lock=_lock`);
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
    wordCount,
    words,
    wordChecks,
    cellCount,
    cells,
    cellChecks,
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
