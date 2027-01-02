import { createHash, randomInt } from "node:crypto";

import {
  SHIELD_VERSION,
  buildPayloadLua,
  buildPrologueLua,
  buildRenameMap,
  buildShieldPayload,
  buildTrapProtectionLua,
  computeWatermarkTag,
  getTrapProtectionNames,
  normalizeProtection,
  transformLua
} from "./protection-layer.js";
import {
  buildOfflineV2RuntimeLua,
  getOfflineV2Layers,
  normalizeOfflineV2
} from "../security/stage2/offline-runtime-v2.js";

/**
 * VXC-WORD-INSN-10
 * Drop-in replacement for src/obfuscator/luau-exporter.js
 *
 * Flow (protect → encode → decode):
 *   1. Optional source-level protection preamble is injected into the
 *      user script (locks / watermark binding) before tokenization.
 *   2. The combined source is tokenized and encoded into the word-instruction
 *      VM program (never stored as one plaintext blob; never loadstring'd).
 *   3. At runtime the VM decodes the payload first, then activates the
 *      protection system inside the same vx_run session so anti-dump,
 *      attestation and guards run against the post-decode state (not as an
 *      outer wrapper around an already-decoded script).
 *
 * Every significant Luau word becomes its own instruction.
 * Keywords and operators are opcodes (no plaintext).
 * Identifiers, numbers, and strings are sealed per occurrence.
 */

const MAX_SOURCE_SIZE = 100_000;
const MAX_TOKENS = 50_000;
const ARG_NONE = 262143;
const BLOCK_SIZE = 16;
const MAX_DEPTH = 400;

const KEYWORDS = new Set([
  "and", "break", "continue", "do", "else",
  "elseif", "end", "export", "false", "for",
  "function", "if", "in", "local", "nil",
  "not", "or", "repeat", "return", "then",
  "true", "type", "until", "while"
]);

const MULTI_OPS = [
  "...", "//", "==", "~=", "<=", ">=",
  "::", "..", "+=", "-=", "*=", "/=",
  "%=", "^=", "->"
];

const SINGLE_OPS = "+-*/%^#=<>()[]{}.,;:";

const ID = Object.freeze({
  IDENT: 1,
  NUMBER: 2,
  STRING: 3,
  EOF: 4,
  AND: 5,
  BREAK: 6,
  CONTINUE: 7,
  DO: 8,
  ELSE: 9,
  ELSEIF: 10,
  END: 11,
  EXPORT: 12,
  FALSE: 13,
  FOR: 14,
  FUNCTION: 15,
  IF: 16,
  IN: 17,
  LOCAL: 18,
  NIL: 19,
  NOT: 20,
  OR: 21,
  REPEAT: 22,
  RETURN: 23,
  THEN: 24,
  TRUE: 25,
  TYPE: 26,
  UNTIL: 27,
  WHILE: 28,
  DOT3: 29,
  FLOORDIV: 30,
  EQ: 31,
  NE: 32,
  LE: 33,
  GE: 34,
  COLON2: 35,
  CONCAT: 36,
  ADD_EQ: 37,
  SUB_EQ: 38,
  MUL_EQ: 39,
  DIV_EQ: 40,
  MOD_EQ: 41,
  POW_EQ: 42,
  ARROW: 43,
  ADD: 44,
  SUB: 45,
  MUL: 46,
  DIV: 47,
  MOD: 48,
  POW: 49,
  LEN: 50,
  ASSIGN: 51,
  LT: 52,
  GT: 53,
  LPAREN: 54,
  RPAREN: 55,
  LBRACK: 56,
  RBRACK: 57,
  LBRACE: 58,
  RBRACE: 59,
  DOT: 60,
  COMMA: 61,
  SEMI: 62,
  COLON: 63
});

const KEYWORD_ID = Object.freeze({
  and: ID.AND,
  break: ID.BREAK,
  continue: ID.CONTINUE,
  do: ID.DO,
  else: ID.ELSE,
  elseif: ID.ELSEIF,
  end: ID.END,
  export: ID.EXPORT,
  false: ID.FALSE,
  for: ID.FOR,
  function: ID.FUNCTION,
  if: ID.IF,
  in: ID.IN,
  local: ID.LOCAL,
  nil: ID.NIL,
  not: ID.NOT,
  or: ID.OR,
  repeat: ID.REPEAT,
  return: ID.RETURN,
  then: ID.THEN,
  true: ID.TRUE,
  type: ID.TYPE,
  until: ID.UNTIL,
  while: ID.WHILE
});

const OP_ID = Object.freeze({
  "...": ID.DOT3,
  "//": ID.FLOORDIV,
  "==": ID.EQ,
  "~=": ID.NE,
  "<=": ID.LE,
  ">=": ID.GE,
  "::": ID.COLON2,
  "..": ID.CONCAT,
  "+=": ID.ADD_EQ,
  "-=": ID.SUB_EQ,
  "*=": ID.MUL_EQ,
  "/=": ID.DIV_EQ,
  "%=": ID.MOD_EQ,
  "^=": ID.POW_EQ,
  "->": ID.ARROW,
  "+": ID.ADD,
  "-": ID.SUB,
  "*": ID.MUL,
  "/": ID.DIV,
  "%": ID.MOD,
  "^": ID.POW,
  "#": ID.LEN,
  "=": ID.ASSIGN,
  "<": ID.LT,
  ">": ID.GT,
  "(": ID.LPAREN,
  ")": ID.RPAREN,
  "[": ID.LBRACK,
  "]": ID.RBRACK,
  "{": ID.LBRACE,
  "}": ID.RBRACE,
  ".": ID.DOT,
  ",": ID.COMMA,
  ";": ID.SEMI,
  ":": ID.COLON
});

const COMPOUND_BASE = Object.freeze({
  "+=": ID.ADD,
  "-=": ID.SUB,
  "*=": ID.MUL,
  "/=": ID.DIV,
  "%=": ID.MOD,
  "^=": ID.POW
});

const PREC = Object.freeze({
  or: 1,
  and: 2,
  "==": 3,
  "~=": 3,
  "<": 3,
  ">": 3,
  "<=": 3,
  ">=": 3,
  "..": 4,
  "+": 5,
  "-": 5,
  "*": 6,
  "/": 6,
  "//": 6,
  "%": 6,
  "^": 8
});

const RIGHT_ASSOC = new Set(["..", "^"]);

export function tokenize(source) {
  if (typeof source !== "string") {
    throw new TypeError("Source must be a string.");
  }

  const tokens = [];
  let i = 0;
  let line = 1;
  let column = 1;

  function advance(value) {
    for (const char of value) {
      if (char === "\n") {
        line++;
        column = 1;
      } else {
        column++;
      }
    }
    i += value.length;
  }

  function add(type, value, startLine, startColumn) {
    tokens.push({
      type,
      value,
      line: startLine,
      column: startColumn
    });
  }

  while (i < source.length) {
    const startLine = line;
    const startColumn = column;
    const rest = source.slice(i);

    if (/^\s/.test(rest)) {
      advance(rest.match(/^\s+/)[0]);
      continue;
    }

    if (rest.startsWith("--")) {
      const longComment = /^--\[(=*)\[/.exec(rest);

      if (longComment) {
        const close = `]${longComment[1]}]`;
        const end = source.indexOf(close, i + longComment[0].length);

        if (end < 0) {
          throw new SyntaxError("Unclosed long comment");
        }

        advance(source.slice(i, end + close.length));
      } else {
        advance(rest.match(/^--[^\n]*/)[0]);
      }
      continue;
    }

    const longString = /^\[(=*)\[/.exec(rest);

    if (longString) {
      const close = `]${longString[1]}]`;
      const end = source.indexOf(close, i + longString[0].length);

      if (end < 0) {
        throw new SyntaxError("Unclosed long string");
      }

      const value = source.slice(i, end + close.length);
      advance(value);
      add("string", value, startLine, startColumn);
      continue;
    }

    if (rest[0] === '"' || rest[0] === "'") {
      const quote = rest[0];
      let j = 1;
      let closed = false;

      while (j < rest.length) {
        if (rest[j] === "\\") {
          j += 2;
          continue;
        }
        if (rest[j] === quote) {
          j++;
          closed = true;
          break;
        }
        if (rest[j] === "\n") break;
        j++;
      }

      if (!closed) {
        throw new SyntaxError(`Unclosed string at ${line}:${column}`);
      }

      const value = rest.slice(0, j);
      advance(value);
      add("string", value, startLine, startColumn);
      continue;
    }

    const number = /^(?:0[xX][\da-fA-F]+(?:\.[\da-fA-F]*)?(?:[pP][+-]?\d+)?|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)/.exec(rest);

    if (number) {
      advance(number[0]);
      add("number", number[0], startLine, startColumn);
      continue;
    }

    const identifier = /^[A-Za-z_]\w*/.exec(rest);

    if (identifier) {
      const value = identifier[0];
      advance(value);
      add(
        KEYWORDS.has(value) ? "keyword" : "identifier",
        value,
        startLine,
        startColumn
      );
      continue;
    }

    const operator = MULTI_OPS.find((op) => rest.startsWith(op));

    if (operator) {
      advance(operator);
      add("operator", operator, startLine, startColumn);
      continue;
    }

    if (SINGLE_OPS.includes(rest[0])) {
      const value = rest[0];
      advance(value);
      add("operator", value, startLine, startColumn);
      continue;
    }

    throw new SyntaxError(
      `Unexpected character '${rest[0]}' at ${line}:${column}`
    );
  }

  tokens.push({ type: "eof", value: "<eof>", line, column });
  return tokens;
}

function unescapeLuaString(raw) {
  if (raw.startsWith("[")) {
    const open = /^\[(=*)\[/.exec(raw);
    if (!open) throw new SyntaxError("Bad long string");
    const close = `]${open[1]}]`;
    if (!raw.endsWith(close)) throw new SyntaxError("Bad long string");
    return raw.slice(open[0].length, raw.length - close.length);
  }

  const quote = raw[0];
  if (raw[raw.length - 1] !== quote) {
    throw new SyntaxError("Bad string");
  }

  let out = "";
  const end = raw.length - 1;

  for (let i = 1; i < end;) {
    if (raw[i] !== "\\") {
      out += raw[i++];
      continue;
    }

    i++;
    if (i >= end) throw new SyntaxError("Bad escape");
    const c = raw[i++];
    const simple = {
      n: "\n",
      t: "\t",
      r: "\r",
      a: "\u0007",
      b: "\b",
      f: "\f",
      v: "\v",
      "\\": "\\",
      "\"": "\"",
      "'": "'",
      "\n": "\n"
    };

    if (Object.prototype.hasOwnProperty.call(simple, c)) {
      out += simple[c];
      continue;
    }

    if (c === "\r") {
      if (raw[i] === "\n") i++;
      out += "\n";
      continue;
    }

    if (c === "z") {
      while (i < end && /\s/.test(raw[i])) i++;
      continue;
    }

    if (c === "x") {
      const hex = raw.slice(i, i + 2);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
        throw new SyntaxError("Bad hex escape");
      }
      out += String.fromCharCode(parseInt(hex, 16));
      i += 2;
      continue;
    }

    if (c === "u") {
      if (raw[i] !== "{") throw new SyntaxError("Bad unicode escape");
      const j = raw.indexOf("}", i + 1);
      if (j < 0 || j >= end) throw new SyntaxError("Bad unicode escape");
      const hex = raw.slice(i + 1, j);
      if (!/^[0-9a-fA-F]+$/.test(hex)) {
        throw new SyntaxError("Bad unicode escape");
      }
      const cp = parseInt(hex, 16);
      if (cp > 0x10ffff) throw new SyntaxError("Bad unicode escape");
      out += String.fromCodePoint(cp);
      i = j + 1;
      continue;
    }

    if (c >= "0" && c <= "9") {
      let digits = c;
      for (let k = 0; k < 2; k++) {
        if (i < end && raw[i] >= "0" && raw[i] <= "9") digits += raw[i++];
      }
      const n = Number(digits);
      if (n > 255) throw new SyntaxError("Bad decimal escape");
      out += String.fromCharCode(n);
      continue;
    }

    throw new SyntaxError(`Bad escape '\\${c}'`);
  }

  return out;
}

function tokenSemantic(token) {
  if (token.type === "keyword") return KEYWORD_ID[token.value];
  if (token.type === "operator") return OP_ID[token.value];
  if (token.type === "identifier") return ID.IDENT;
  if (token.type === "number") return ID.NUMBER;
  if (token.type === "string") return ID.STRING;
  return undefined;
}

// Dead-code / junk padding: a handful of fully self-contained `do...end`
// blocks prepended to the source before tokenization. Each block only ever
// declares and touches its own block-local variables, so no matter which
// branch runs, it can have zero observable effect on the real program --
// unlike a mid-stream splice (which would need full statement-boundary
// tracking to stay safe), prepending before the first real token is always
// syntactically valid regardless of what the user's script starts or ends
// with (including scripts whose last statement is a `return`).
function randIdent(prefix) {
  let s = prefix;
  for (let i = 0; i < 6; i++) s += "abcdefghijklmnopqrstuvwxyz0123456789"[randomInt(0, 36)];
  return s;
}

function generateDeadCode(blockCount) {
  const blocks = [];
  const cmp = ["<", ">", "<=", ">=", "==", "~="];
  for (let i = 0; i < blockCount; i++) {
    const a = randIdent("_dc");
    const b = randIdent("_dc");
    const n1 = randomInt(1, 100000);
    const n2 = randomInt(1, 100000);
    const n3 = randomInt(1, 1000);
    const op = cmp[randomInt(0, cmp.length)];
    blocks.push(
      `do local ${a}=${n1} local ${b}=${n2} if ${a}${op}${b} then ${a}=${a}+${n3} else ${a}=${a}-${n3} end end`
    );
  }
  return blocks.join("\n");
}

/**
 * Source-level protection preamble (protect → encode step).
 * Emitted as real Luau that is tokenized with the user script so place/user
 * locks and watermark binding execute as VM instructions after decode, not as
 * an outer post-decode wrapper.
 */
function injectSourceProtectionPreamble(source, config) {
  if (!config || !config.enabled) return source;
  const parts = [];
  parts.push("do");
  parts.push('local _vxc_sp_ok, _vxc_sp_err = pcall(function()');

  if (config.requireGame) {
    parts.push('if type(game) ~= "userdata" and type(game) ~= "table" then error("vxc:game-required", 0) end');
  }

  if (config.lockPlace && config.lockPlace.length > 0) {
    const list = config.lockPlace.join(",");
    parts.push(`do
local _pid = nil
pcall(function()
if game and game.PlaceId ~= nil then _pid = game.PlaceId end
end)
local _allowed = {${list}}
local _hit = false
if type(_pid) == "number" then
for i = 1, #_allowed do
if _allowed[i] == _pid then _hit = true break end
end
end
if not _hit then error("vxc:place-lock", 0) end
end`);
  }

  if (config.lockUser && config.lockUser.length > 0) {
    const list = config.lockUser.join(",");
    parts.push(`do
local _uid = nil
pcall(function()
local _pl = game and game:GetService("Players")
local _lp = _pl and _pl.LocalPlayer
if _lp and _lp.UserId ~= nil then _uid = _lp.UserId end
end)
local _allowed = {${list}}
local _hit = false
if type(_uid) == "number" then
for i = 1, #_allowed do
if _allowed[i] == _uid then _hit = true break end
end
end
if not _hit then error("vxc:user-lock", 0) end
end`);
  }

  if (config.watermark) {
    const tag = computeWatermarkTag(config.watermark);
    // Bind a dead local whose value is the watermark tag hash so the encoded
    // program carries a traceable constant without printing it.
    parts.push(`local _vxc_wm = "${tag}"`);
    parts.push("if type(_vxc_wm) ~= \"string\" or #_vxc_wm < 8 then error(\"vxc:wm\", 0) end");
  }

  parts.push("end)");
  parts.push("if not _vxc_sp_ok then error(tostring(_vxc_sp_err), 0) end");
  parts.push("end");

  // If no source-level checks were configured, skip the empty do-block.
  const hasAny =
    config.requireGame ||
    (config.lockPlace && config.lockPlace.length > 0) ||
    (config.lockUser && config.lockUser.length > 0) ||
    Boolean(config.watermark);
  if (!hasAny) return source;

  return `${parts.join("\n")}\n${source}`;
}

function tokenPayload(token) {
  if (token.type === "identifier" || token.type === "number") return token.value;
  if (token.type === "string") return unescapeLuaString(token.value);
  if (token.type === "keyword" && token.value === "type") return "type";
  return null;
}

class Syntax {
  constructor(tokens) {
    this.tokens = tokens;
    this.i = 0;
    this.loop = 0;
    this.varargOk = true;
    this.depth = 0;
  }

  get cur() {
    return this.tokens[this.i];
  }

  fail(message) {
    const tok = this.cur;
    throw new SyntaxError(`${message} at ${tok.line}:${tok.column}`);
  }

  pull() {
    const tok = this.cur;
    this.i++;
    return tok;
  }

  isKw(value) {
    return this.cur.type === "keyword" && this.cur.value === value;
  }

  isOp(value) {
    return this.cur.type === "operator" && this.cur.value === value;
  }

  isIdent() {
    return this.cur.type === "identifier";
  }

  at(offset, type, value) {
    const tok = this.tokens[this.i + offset];
    if (!tok) return false;
    return tok.type === type && tok.value === value;
  }

  guard() {
    if (
      this.isKw("export") ||
      this.isOp("::") ||
      this.isOp("->")
    ) {
      this.fail(
        "Unsupported Luau syntax for word-instruction virtualization"
      );
    }
  }

  stopped(stops) {
    if (this.cur.type === "eof") return stops.has("<eof>");
    if (this.cur.type === "keyword" && stops.has(this.cur.value)) return true;
    if (this.cur.type === "operator" && stops.has(this.cur.value)) return true;
    return false;
  }

  parseName() {
    if (!this.isIdent()) this.fail("Expected name");
    return this.pull().value;
  }

  parse() {
    this.parseBlock(new Set(["<eof>"]));
    if (this.cur.type !== "eof") this.fail("Unexpected trailing token");
  }

  parseBlock(stops) {
    while (!this.stopped(stops)) {
      if (this.cur.type === "eof") this.fail("Unexpected end of source");
      this.guard();
      if (this.isOp(";")) {
        this.pull();
        continue;
      }
      const kind = this.parseStat();
      if (kind === "return") {
        if (this.isOp(";")) this.pull();
        if (!this.stopped(stops)) {
          this.fail("return must be the last statement in its block");
        }
        break;
      }
    }
  }

  parseStat() {
    this.guard();

    if (this.isKw("local")) {
      this.pull();
      if (this.isKw("function")) {
        this.pull();
        this.parseName();
        this.parseFuncbody();
        return "localfunction";
      }
      this.parseName();
      while (this.isOp(",")) {
        this.pull();
        this.parseName();
      }
      if (this.isOp("=")) {
        this.pull();
        this.parseExplist();
      }
      return "local";
    }

    if (this.isKw("function")) {
      this.pull();
      this.parseName();
      while (this.isOp(".")) {
        this.pull();
        this.parseName();
      }
      if (this.isOp(":")) {
        this.pull();
        this.parseName();
      }
      this.parseFuncbody();
      return "function";
    }

    if (this.isKw("if")) {
      this.pull();
      while (true) {
        this.parseExpr(1);
        if (!this.isKw("then")) this.fail("Expected then");
        this.pull();
        this.parseBlock(new Set(["else", "elseif", "end"]));
        if (this.isKw("elseif")) {
          this.pull();
          continue;
        }
        break;
      }
      if (this.isKw("else")) {
        this.pull();
        this.parseBlock(new Set(["end"]));
      }
      if (!this.isKw("end")) this.fail("Expected end");
      this.pull();
      return "if";
    }

    if (this.isKw("while")) {
      this.pull();
      this.parseExpr(1);
      if (!this.isKw("do")) this.fail("Expected do");
      this.pull();
      this.loop++;
      this.parseBlock(new Set(["end"]));
      this.loop--;
      if (!this.isKw("end")) this.fail("Expected end");
      this.pull();
      return "while";
    }

    if (this.isKw("repeat")) {
      this.pull();
      this.loop++;
      this.parseBlock(new Set(["until"]));
      this.loop--;
      if (!this.isKw("until")) this.fail("Expected until");
      this.pull();
      this.parseExpr(1);
      return "repeat";
    }

    if (this.isKw("for")) {
      this.pull();
      this.parseName();
      if (this.isOp("=")) {
        this.pull();
        this.parseExpr(1);
        if (!this.isOp(",")) this.fail("Expected comma");
        this.pull();
        this.parseExpr(1);
        if (this.isOp(",")) {
          this.pull();
          this.parseExpr(1);
        }
      } else {
        while (this.isOp(",")) {
          this.pull();
          this.parseName();
        }
        if (!this.isKw("in")) this.fail("Expected in");
        this.pull();
        this.parseExplist();
      }
      if (!this.isKw("do")) this.fail("Expected do");
      this.pull();
      this.loop++;
      this.parseBlock(new Set(["end"]));
      this.loop--;
      if (!this.isKw("end")) this.fail("Expected end");
      this.pull();
      return "for";
    }

    if (this.isKw("do")) {
      this.pull();
      this.parseBlock(new Set(["end"]));
      if (!this.isKw("end")) this.fail("Expected end");
      this.pull();
      return "do";
    }

    if (this.isKw("return")) {
      this.pull();
      if (!this.returnCanStop()) this.parseExplist();
      return "return";
    }

    if (this.isKw("break") || this.isKw("continue")) {
      if (this.loop <= 0) {
        this.fail(`${this.cur.value} is outside a loop`);
      }
      this.pull();
      return "jump";
    }

    if (!(this.isIdent() || this.isKw("type") || this.isOp("("))) {
      this.fail("Invalid statement");
    }

    const targets = [this.parsePrefix()];
    while (this.isOp(",")) {
      this.pull();
      targets.push(this.parsePrefix());
    }

    if (this.isOp("=") || Object.prototype.hasOwnProperty.call(COMPOUND_BASE, this.cur.value)) {
      const compound = this.cur.value !== "=";
      if (compound && targets.length !== 1) {
        this.fail("Compound assignment needs one target");
      }
      this.pull();
      if (compound) this.parseExpr(1);
      else this.parseExplist();
      return "assign";
    }

    if (targets.length !== 1 || !this.isCall) {
      this.fail("Expected call");
    }
    return "call";
  }

  returnCanStop() {
    return (
      this.cur.type === "eof" ||
      this.isOp(";") ||
      this.isKw("end") ||
      this.isKw("else") ||
      this.isKw("elseif") ||
      this.isKw("until")
    );
  }

  parseFuncbody() {
    if (!this.isOp("(")) this.fail("Expected '('");
    this.pull();
    const seen = new Set();
    const add = (name) => {
      if (seen.has(name)) this.fail(`Duplicate parameter '${name}'`);
      seen.add(name);
    };
    let vararg = false;
    if (!this.isOp(")")) {
      if (this.isOp("...")) {
        vararg = true;
        this.pull();
      } else {
        add(this.parseName());
        while (this.isOp(",")) {
          this.pull();
          if (this.isOp("...")) {
            vararg = true;
            this.pull();
            break;
          }
          add(this.parseName());
        }
      }
    }
    if (!this.isOp(")")) this.fail("Expected ')'");
    this.pull();
    const savedLoop = this.loop;
    const savedVararg = this.varargOk;
    this.loop = 0;
    this.varargOk = vararg;
    this.parseBlock(new Set(["end"]));
    this.loop = savedLoop;
    this.varargOk = savedVararg;
    if (!this.isKw("end")) this.fail("Expected end");
    this.pull();
  }

  parseExplist() {
    this.parseExpr(1);
    while (this.isOp(",")) {
      this.pull();
      this.parseExpr(1);
    }
  }

  enter() {
    this.depth++;
    if (this.depth > MAX_DEPTH) this.fail("Expression too deep");
  }

  leave() {
    this.depth--;
  }

  parseExpr(minp) {
    this.enter();
    this.guard();
    if (this.isKw("not") || this.isOp("-") || this.isOp("#")) {
      this.pull();
      this.parseExpr(8);
    } else {
      this.parseAtom();
    }

    while (true) {
      const prec = PREC[this.cur.value];
      if (prec === undefined || prec < minp) break;
      const op = this.cur.value;
      this.pull();
      const next = RIGHT_ASSOC.has(op) ? prec : prec + 1;
      this.parseExpr(next);
    }
    this.leave();
  }

  parseAtom() {
    if (this.isKw("nil") || this.isKw("true") || this.isKw("false")) {
      this.pull();
      return;
    }
    if (this.cur.type === "number" || this.cur.type === "string") {
      if (this.cur.type === "string") unescapeLuaString(this.cur.value);
      this.pull();
      return;
    }
    if (this.isOp("...")) {
      if (!this.varargOk) this.fail("Cannot use '...' outside a vararg function");
      this.pull();
      return;
    }
    if (this.isKw("function")) {
      this.pull();
      this.parseFuncbody();
      return;
    }
    if (this.isOp("{")) {
      this.parseTable();
      return;
    }
    if (this.isKw("if")) {
      this.parseIfExp();
      return;
    }
    if (this.isIdent() || this.isKw("type") || this.isOp("(")) {
      this.parsePrefix();
      return;
    }
    this.fail("Expected expression");
  }

  parseIfExp() {
    this.pull();
    while (true) {
      this.parseExpr(1);
      if (!this.isKw("then")) this.fail("Expected then");
      this.pull();
      this.parseExpr(1);
      if (this.isKw("elseif")) {
        this.pull();
        continue;
      }
      break;
    }
    if (!this.isKw("else")) this.fail("Expected else");
    this.pull();
    this.parseExpr(1);
  }

  parsePrefix() {
    this.isCall = false;
    if (this.isOp("(")) {
      this.pull();
      this.parseExpr(1);
      if (!this.isOp(")")) this.fail("Expected ')'");
      this.pull();
    } else if (this.isIdent() || this.isKw("type")) {
      this.pull();
    } else {
      this.fail("Expected prefix expression");
    }
    this.parseSuffix();
  }

  parseSuffix() {
    while (true) {
      if (this.isOp(".")) {
        this.isCall = false;
        this.pull();
        if (!this.isIdent()) this.fail("Expected field name");
        this.pull();
      } else if (this.isOp("[")) {
        this.isCall = false;
        this.pull();
        this.parseExpr(1);
        if (!this.isOp("]")) this.fail("Expected ']'");
        this.pull();
      } else if (this.isOp(":")) {
        this.pull();
        if (!this.isIdent()) this.fail("Expected method name");
        this.pull();
        this.parseArgs();
        this.isCall = true;
      } else if (
        this.isOp("(") ||
        this.isOp("{") ||
        this.cur.type === "string"
      ) {
        this.parseArgs();
        this.isCall = true;
      } else {
        break;
      }
    }
  }

  parseArgs() {
    if (this.isOp("(")) {
      this.pull();
      if (!this.isOp(")")) this.parseExplist();
      if (!this.isOp(")")) this.fail("Expected ')'");
      this.pull();
      return;
    }
    if (this.isOp("{")) {
      this.parseTable();
      return;
    }
    if (this.cur.type === "string") {
      unescapeLuaString(this.cur.value);
      this.pull();
      return;
    }
    this.fail("Expected arguments");
  }

  parseTable() {
    if (!this.isOp("{")) this.fail("Expected '{'");
    this.pull();
    while (!this.isOp("}")) {
      if (this.cur.type === "eof") this.fail("Unclosed table");
      if (this.isOp("[")) {
        this.pull();
        this.parseExpr(1);
        if (!this.isOp("]")) this.fail("Expected ']'");
        this.pull();
        if (!this.isOp("=")) this.fail("Expected '='");
        this.pull();
        this.parseExpr(1);
      } else if (this.isIdent() && this.at(1, "operator", "=")) {
        this.pull();
        this.pull();
        this.parseExpr(1);
      } else {
        this.parseExpr(1);
      }
      if (this.isOp(",") || this.isOp(";")) this.pull();
      else if (!this.isOp("}")) this.fail("Expected ',' or '}'");
    }
    this.pull();
  }
}

function validate(tokens) {
  new Syntax(tokens).parse();
}

function u32(n) {
  const m = 4294967296;
  return ((n % m) + m) % m;
}

// ---------------------------------------------------------------------------
// Integrity primitives (VXC-INTEGRITY-10.2)
// Client-side seals are tamper-evident, not secret signatures. Strengthening
// focuses on avalanche, cross-layer binding, and making single-lane patches
// insufficient: word MAC, secondary seal, chain, cell, block, map, and a
// global program fingerprint must all stay consistent.
// ---------------------------------------------------------------------------

// All integrity mixes use only u32 arithmetic (+, *, %) so the Luau runtime
// can mirror them exactly without bit32 / XOR.

/** 15-bit primary MAC packed into each instruction word (format-compatible). */
function macOf(pop, arg, index, salt) {
  let x = u32(salt + index * 131 + pop * 17 + arg * 3);
  x = u32(x * 33 + 7);
  x = u32(x * 65599 + salt * 257 + index * 19 + 0x2f1b);
  x = u32(x * 33 + pop * 131 + arg * 17 + 101);
  x = u32(x * 257 + index * 71 + salt * 13 + 29);
  return x % 32768;
}

function packWord(pop, arg, index, salt) {
  const mac = macOf(pop, arg, index, salt);
  return pop * 8589934592 + arg * 32768 + mac;
}

// Independent secondary integrity lanes (full 32-bit).
function wordSeal(pop, arg, index, salt) {
  let x = u32(salt + index * 65599 + pop * 257 + arg * 17 + 0x51ed);
  x = u32(x * 33 + 17);
  x = u32(x * 65599 + salt * 131 + index * 29 + 0x27d4eb2d);
  x = u32(x * 33 + pop * 97 + arg * 11 + index + 29);
  x = u32(x * 257 + salt * 19 + 0x2f1b);
  return x;
}

function cellSeal(bytes, index, salt) {
  let x = u32(salt + index * 97 + 0x51ed);
  for (let j = 0; j < bytes.length; j++) {
    x = u32(x * 33 + bytes[j] + (j + 1) * 17);
    x = u32(x * 257 + index * 13 + j * 31 + 11);
  }
  x = u32(x * 65599 + salt * 19 + index * 7 + 0x2f1b);
  return x;
}

// Independent block-level seal over the (unfolded) per-cell digests, in
// fixed-size BLOCK_SIZE groups. Covers the cell table as a shape as well as
// byte-for-byte: splicing/reordering/dropping a whole cell changes which
// cells fall in which block, so even a change that happened to preserve
// every individual cellSeal would still move the block boundaries.
function blockSeal(cellChecks, blockIndex, blockSize, salt) {
  let x = u32(salt + blockIndex * 193 + 0x71a92);
  const first = (blockIndex - 1) * blockSize;
  const last = Math.min(first + blockSize, cellChecks.length);
  for (let i = first; i < last; i++) {
    x = u32(x * 33 + cellChecks[i] * 17 + (i + 1) * 31);
    x = u32(x * 257 + blockIndex * 13 + i * 19 + 11);
  }
  x = u32(x * 65599 + salt * 29 + blockIndex * 7 + 0x2f1b);
  return x;
}

function mapSeal(map) {
  let x = u32(0x9e3779b9);
  for (const key of Object.keys(map).map(Number).sort((a, b) => a - b)) {
    x = u32(x * 33 + key * 31 + map[key] * 17);
    x = u32(x * 257 + key * 13 + map[key] * 19 + 11);
  }
  x = u32(x * 65599 + 0x2f1b);
  return x;
}

// Whole-stream chain digest. Unlike the per-word mac/seal (which only see
// their own index, pop and arg), every step here folds the PREVIOUS step's
// output back in. Patching, deleting or splicing any single instruction -
// even one that keeps a perfectly valid per-word mac/seal for its slot -
// changes the running value for every instruction after it, so the whole
// chain has to be rebuilt by hand instead of just one word's checks.
function chainSeed(salt) {
  return u32(salt * 7 + 0x2f1b + 0x9e3779b1);
}

function chainStep(chain, pop, arg, index, salt) {
  let x = u32(chain + salt + index * 193 + pop * 131 + arg * 71 + 11);
  x = u32(x * 33 + 101);
  x = u32(x * 65599 + salt * 257 + pop * 17 + 0x2f1b);
  x = u32(x * 33 + pop + 7);
  x = u32(x * 33 + arg + 13);
  x = u32(x * 257 + index * 19 + 29);
  return x;
}

/** Independent second chain (different constants) — dual-path integrity. */
function chainSeed2(salt) {
  return u32(salt * 11 + 0x51ed + 0x27d4eb2d);
}

function chainStep2(chain, pop, arg, index, salt) {
  let x = u32(chain + salt * 3 + index * 211 + pop * 149 + arg * 83 + 23);
  x = u32(x * 37 + 131);
  x = u32(x * 65521 + salt * 193 + arg * 29 + 0x51ed);
  x = u32(x * 37 + pop + 19);
  x = u32(x * 41 + arg + 31);
  x = u32(x * 263 + index * 23 + 43);
  return x;
}

/**
 * Cross-layer program fingerprint: binds salt, header, map seal, build-time
 * chains, payload tag, and table sizes so a patch that only fixes one lane fails.
 */
function programFingerprint({
  salt,
  header,
  opcodeCheck,
  chainCheck,
  chainCheck2,
  payloadTag,
  wordCount,
  cellCount
}) {
  let x = u32(0xa511e9b3);
  x = u32(x * 33 + salt);
  x = u32(x * 65599 + header + 0x2f1b);
  x = u32(x * 33 + opcodeCheck + 17);
  x = u32(x * 257 + chainCheck + 29);
  x = u32(x * 33 + (chainCheck2 || 0) + 47);
  x = u32(x * 257 + (payloadTag || 0) + 61);
  x = u32(x * 33 + wordCount * 131 + cellCount * 17 + 0x51ed);
  x = u32(x * 65599 + salt * 19 + 11);
  return x;
}

/**
 * Payload table tag: digest over raw word seals + cell seals + block seals +
 * map seal. Verified immediately after decode/unpack, before session fold.
 */
function payloadTableTag({ salt, wordChecks, cellChecks, blockChecks, opcodeCheck }) {
  let x = u32(salt * 0x9e3779b9 + 0xa511e9b3);
  for (let i = 0; i < wordChecks.length; i++) {
    x = u32(x * 33 + wordChecks[i] + (i + 1) * 17);
  }
  x = u32(x * 65599 + wordChecks.length * 131 + 0x2f1b);
  for (let i = 0; i < cellChecks.length; i++) {
    x = u32(x * 33 + cellChecks[i] + (i + 1) * 19);
  }
  x = u32(x * 257 + cellChecks.length * 97 + 29);
  for (let i = 0; i < blockChecks.length; i++) {
    x = u32(x * 33 + blockChecks[i] + (i + 1) * 23);
  }
  x = u32(x * 65599 + opcodeCheck + 0x51ed);
  return x;
}

function sealBytes(bytes, index, salt, domain) {
  // Domain separation keeps recipe metadata and literal fragments on distinct
  // keystream domains while preserving the existing per-cell format.
  let key = u32(salt * index + 2654435769 + domain * 2246822519);
  const out = [];
  for (let j = 0; j < bytes.length; j++) {
    key = u32(key * 1664525 + 1013904223 + j);
    out.push(bytes[j] ^ (key % 256));
  }
  return out;
}

// Split a string payload into 2-6 random byte chunks so no single cell in
// the final table ever holds a complete literal. Short payloads (<=1 byte)
// are left whole -- there is nothing meaningful to fragment.
function splitPayload(text, rng) {
  const bytes = Buffer.from(String(text), "utf8");
  if (bytes.length <= 1) return [bytes];
  const chunks = [];
  let i = 0;
  while (i < bytes.length) {
    const remain = bytes.length - i;
    let sz;
    if (remain <= 2) sz = remain;
    else {
      const maxSz = Math.min(5, remain);
      sz = 1 + randomBelow(rng, maxSz);
    }
    chunks.push(bytes.subarray(i, i + sz));
    i += sz;
  }
  if (chunks.length === 1 && bytes.length > 2) {
    const mid = 1 + randomBelow(rng, bytes.length - 1);
    return [bytes.subarray(0, mid), bytes.subarray(mid)];
  }
  // Cap extreme fragmentation (very long strings) to a sane cell count.
  if (chunks.length > 6) {
    const merged = [];
    const group = Math.ceil(chunks.length / 6);
    for (let g = 0; g < chunks.length; g += group) {
      merged.push(Buffer.concat(chunks.slice(g, g + group)));
    }
    return merged;
  }
  return chunks;
}

// Recipe cell format: [n:u8][idx1:u16 LE]...[idxN:u16 LE] -- the (shuffled,
// 1-based) cell indices of this payload's fragments, in original order.
// Deliberately has no "min_pc" progress gate: with single-pass decode this
// VM always reads a word's operand at the exact instant it is produced, so
// a build-time "earliest legitimate pc" gate can only ever match or be
// looser than that -- it adds no real anti-dump value here, and an earlier,
// more complex version of this layer carried exactly this kind of
// always-true-in-theory invariant that still broke real exports in
// practice. Simpler and exactly as strong for this architecture.
function encodeRecipe(cellIndices, semantic) {
  // Recipe header: [semantic:u8][fragment-count:u8][indices:u16 LE...]
  const buf = Buffer.alloc(2 + cellIndices.length * 2);
  buf[0] = semantic & 0xff;
  buf[1] = cellIndices.length & 0xff;
  for (let i = 0; i < cellIndices.length; i++) {
    buf.writeUInt16LE(cellIndices[i] & 0xffff, 2 + i * 2);
  }
  return buf;
}

function makeRng(seed) {
  let state = seed >>> 0;
  if (state === 0) state = 1;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
}

// Return an unbiased integer in [0, upperExclusive). Using `%` directly
// introduces modulo bias whenever the range is not a divisor of 2^32.
// Rejection sampling preserves deterministic builds for a given seed while
// avoiding that avoidable skew in fragment, cell and opcode placement.
function randomBelow(rng, upperExclusive) {
  if (!Number.isSafeInteger(upperExclusive) || upperExclusive < 1 || upperExclusive > 0x100000000) {
    throw new RangeError("Invalid transformation random range.");
  }
  const range = 0x100000000;
  const limit = Math.floor(range / upperExclusive) * upperExclusive;
  let value;
  do {
    value = rng() >>> 0;
  } while (value >= limit);
  return value % upperExclusive;
}

function buildProgram(tokens, seed) {
  const rng = makeRng(seed);
  const salt = randomBelow(rng, 2147483646) + 1;
  const words = [];
  const significant = tokens.filter((token) => token.type !== "eof");

  // Pass 1: build the word list and collect each payload as a set of
  // fragment chunks owned by one recipe. No cell in the final table holds a
  // complete literal -- a dump of C/D gets only ciphertext fragments plus
  // tiny index lists, never a directly readable string.
  const fragmentEntries = []; // bytes, pre-shuffle order
  const recipePlans = []; // { fragIds: number[], wordIndex }
  for (let index = 0; index < significant.length; index++) {
    const token = significant[index];
    const semantic = tokenSemantic(token);
    if (semantic === undefined) {
      throw new SyntaxError(`Unknown token '${token.value}'`);
    }
    const payload = tokenPayload(token);
    words.push(null);
    if (payload !== null) {
      const fragIds = [];
      for (const chunk of splitPayload(payload, rng)) {
        fragIds.push(fragmentEntries.length);
        fragmentEntries.push(chunk);
      }
      recipePlans.push({ fragIds, wordIndex: index });
      words[index] = { semantic, arg: -1 }; // filled in once cells are shuffled
    } else {
      words[index] = { semantic, arg: ARG_NONE };
    }
  }

  // Pass 2: lay out fragments then recipes (pre-shuffle), then Fisher-Yates
  // shuffle the whole cell table so cell position gives no hint of kind or
  // ownership, and remap each recipe's fragment ids to their shuffled,
  // 1-based cell indices.
  const rawCells = fragmentEntries.map((bytes) => ({ kind: "frag", bytes }));
  for (const plan of recipePlans) rawCells.push({ kind: "recipe", plan });

  const order = Array.from({ length: rawCells.length }, (_, i) => i);
  for (let i = order.length - 1; i > 0; i--) {
    const j = randomBelow(rng, i + 1);
    [order[i], order[j]] = [order[j], order[i]];
  }
  const oldToNew = new Array(rawCells.length);
  order.forEach((oldIdx, newIdx) => {
    oldToNew[oldIdx] = newIdx + 1; // 1-based cell index
  });

  const cells = new Array(order.length);
  for (let newIdx = 0; newIdx < order.length; newIdx++) {
    const entry = rawCells[order[newIdx]];
    const cellIndex = newIdx + 1;
    if (entry.kind === "frag") {
      cells[newIdx] = sealBytes(entry.bytes, cellIndex, salt, 2);
    } else {
      const mapped = entry.plan.fragIds.map((fid) => oldToNew[fid]);
      cells[newIdx] = sealBytes(encodeRecipe(mapped, words[entry.plan.wordIndex].semantic), cellIndex, salt, 1);
      words[entry.plan.wordIndex].arg = cellIndex;
    }
  }

  for (const word of words) {
    if (word.arg === -1) throw new Error("Recipe word left unmapped");
  }

  const pops = [];
  const used = new Set();
  while (pops.length < 63) {
    const pop = randomBelow(rng, 4000) + 1;
    if (!used.has(pop)) {
      used.add(pop);
      pops.push(pop);
    }
  }

  const popBySemantic = new Map();
  for (let semantic = 1; semantic <= 63; semantic++) {
    popBySemantic.set(semantic, pops[semantic - 1]);
  }

  const map = {};
  for (const [semantic, pop] of popBySemantic) {
    map[pop] = semantic;
  }

  let chain = chainSeed(salt);
  let chain2 = chainSeed2(salt);
  const packed = words.map((word, index) => {
    const pop = popBySemantic.get(word.semantic);
    chain = chainStep(chain, pop, word.arg, index, salt);
    chain2 = chainStep2(chain2, pop, word.arg, index, salt);
    return packWord(pop, word.arg, index, salt);
  });
  const chainCheck = chain;
  const chainCheck2 = chain2;

  for (let index = 0; index < packed.length; index++) {
    const word = packed[index];
    if (!Number.isSafeInteger(word)) {
      throw new Error("Instruction word is not a safe integer");
    }
    const mac = word % 32768;
    const rest = (word - mac) / 32768;
    const arg = rest % 262144;
    const pop = (rest - arg) / 262144;
    if (macOf(pop, arg, index, salt) !== mac || map[pop] === undefined) {
      throw new Error("Instruction pack check failed");
    }
  }

  const header = macOf(0, packed.length, 0, salt);
  const wordChecks = words.map((word, index) =>
    wordSeal(word.semantic === undefined ? 0 : popBySemantic.get(word.semantic), word.arg, index, salt)
  );
  const cellChecks = cells.map((cell, index) => cellSeal(cell, index + 1, salt));
  const opcodeCheck = mapSeal(map);
  const blockCount = Math.ceil(cellChecks.length / BLOCK_SIZE);
  const blockChecks = Array.from({ length: blockCount }, (_, i) =>
    blockSeal(cellChecks, i + 1, BLOCK_SIZE, salt)
  );
  const payloadTag = payloadTableTag({
    salt,
    wordChecks,
    cellChecks,
    blockChecks,
    opcodeCheck
  });
  const fingerprint = programFingerprint({
    salt,
    header,
    opcodeCheck,
    chainCheck,
    chainCheck2,
    payloadTag,
    wordCount: packed.length,
    cellCount: cells.length
  });

  return {
    salt, header, cells, words: packed, map,
    wordChecks, cellChecks, opcodeCheck, chainCheck, chainCheck2,
    blockChecks, blockSize: BLOCK_SIZE,
    fingerprint, payloadTag
  };
}

function luaRows(values, width) {
  const rows = [];
  for (let i = 0; i < values.length; i += width) {
    rows.push(values.slice(i, i + width).join(","));
  }
  return rows.join(",\n");
}

function fill(template, dict) {
  const keys = Object.keys(dict).sort((a, b) => b.length - a.length);
  let out = template;
  for (const key of keys) {
    out = out.split(`@@${key}@@`).join(String(dict[key]));
  }
  const leftover = out.match(/@@[A-Z0-9_]+@@/);
  if (leftover) {
    throw new Error(`Unreplaced template marker ${leftover[0]}`);
  }
  return out;
}

function minifyGeneratedLuau(source) {
  const out = [];
  let i = 0;
  let pendingSpace = false;
  const push = (value) => {
    if (pendingSpace && out.length) out.push(" ");
    pendingSpace = false;
    out.push(value);
  };
  const longBracket = (at) => {
    if (source[at] !== "[") return null;
    let j = at + 1;
    while (source[j] === "=") j++;
    if (source[j] !== "[") return null;
    const eq = source.slice(at + 1, j);
    const close = "]" + eq + "]";
    const end = source.indexOf(close, j + 1);
    if (end < 0) throw new Error("Unterminated Luau long string in generated output.");
    let value = source.slice(j + 1, end);
    if (value.startsWith("\r\n")) value = value.slice(2);
    else if (value.startsWith("\n") || value.startsWith("\r")) value = value.slice(1);
    const escaped = value
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
      .replace(/\r/g, "\\r")
      .replace(/\n/g, "\\n")
      .replace(/\t/g, "\\t")
      .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, (c) => "\\" + c.charCodeAt(0).toString().padStart(3, "0"));
    return { text: '"' + escaped + '"', end: end + close.length };
  };

  while (i < source.length) {
    const ch = source[i];
    if (/\s/.test(ch)) {
      pendingSpace = true;
      i++;
      continue;
    }
    if (ch === "-" && source[i + 1] === "-") {
      let j = i + 2;
      const block = longBracket(j);
      if (block) {
        i = block.end;
      } else {
        const nl = source.indexOf("\n", j);
        i = nl < 0 ? source.length : nl + 1;
      }
      pendingSpace = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      let j = i + 1;
      while (j < source.length) {
        if (source[j] === "\\") { j += 2; continue; }
        if (source[j] === quote) { j++; break; }
        j++;
      }
      push(source.slice(i, j));
      i = j;
      continue;
    }
    const bracket = longBracket(i);
    if (bracket) {
      push(bracket.text);
      i = bracket.end;
      continue;
    }
    push(ch);
    i++;
  }
  return out.join("").trim();
}

function emitLuau(program, factory, onlineAuth, shield = null, offlineV2 = null) {
  const config = shield && shield.config && shield.config.enabled ? shield.config : null;
  const protectedMode = Boolean(config);

  let payloadLua;
  if (protectedMode && config.encryptTables) {
    payloadLua = buildPayloadLua({
      key: shield.payload.key,
      alphabet: shield.payload.alphabet,
      blob: shield.payload.blob,
      argNone: ARG_NONE,
      antiDump: config.antiDump
    });
  } else {
    const cells = program.cells.map((cell) => `{${cell.join(",")}}`).join(",\n");
    const words = luaRows(program.words, 8);
    const map = Object.keys(program.map)
      .map((pop) => `[${pop}]=${program.map[pop]}`)
      .join(",");
    const wordChecks = luaRows(program.wordChecks, 8);
    const cellChecks = luaRows(program.cellChecks, 8);
    const blockChecks = luaRows(program.blockChecks, 8);
    payloadLua = `Z=${program.salt}
H=${program.header}
C={
${cells}
}
W={
${words}
}
M={${map}}
R={
${wordChecks}
}
D={
${cellChecks}
}
Q={
${blockChecks}
}
QB=${program.blockSize}
MH=${program.opcodeCheck}
CH=${program.chainCheck}
CH2=${program.chainCheck2}
PF=${program.fingerprint}
PT=${program.payloadTag}
NONE=${ARG_NONE}`;
  }

  payloadLua = `${payloadLua}\nT={}`;

  const errorPrefix = protectedMode
    ? `p${(program.salt % 0xfff).toString(16)}:`
    : "vxc:";

  // Prologue now lives inside vx_run (after payload decode). Symbols are
  // session-local so anti-dump / one-shot cleanup cannot leave outer refs.
  const prologueLua = protectedMode
    ? buildPrologueLua(config, errorPrefix)
    : `local _vxc_mark,_vxc_maybeFail,_vxc_forceKick,_vxc_soft
local _vxc_guard,_vxc_dbg,_vxc_timing,_vxc_nancheck,_vxc_guidcheck,_vxc_envlog,_vxc_envscan,_vxc_lock
local _vxc_executorcheck,_vxc_anti_tamper_v2
local _vxc_corrupt
local _vxc_at_ref,_vxc_at_bind,_vxc_at_verify`;

  const trapNames =
    protectedMode && config.trapProtection
      ? getTrapProtectionNames(program.salt)
      : null;
  const trapProtectionLua = trapNames
    ? buildTrapProtectionLua(program.salt)
    : "";
  const completePrologueLua = trapProtectionLua
    ? `${prologueLua}\n${trapProtectionLua}`
    : prologueLua;
  const trapCheckIdent = trapNames ? trapNames.check : null;

  const authGateLua = onlineAuth ? "vxc_online_authorize()" : "";
  const v2RuntimeLua = offlineV2 ? buildOfflineV2RuntimeLua() : "";
  const v2CombinedCheckLua = offlineV2
    ? `local function _vxc_v2c_check()
  local coreOk=check()
  local v2Ok=_vxc_v2_check()
  if not coreOk or not v2Ok then _vxc_v2_failed=true return false end
  return true
end`
    : "";
  const v2CombinedPeriodicLua = offlineV2
    ? "if not _vxc_v2c_check() then _vxc_v2_failed=true end"
    : "check()";

  // Independent, lightweight subsystem validator. Runs alongside (not instead
  // of) check()'s own thorough table/chain validation; it exists so a corrupt
  // M (opcode map) specifically is caught even if other invariants happen to
  // still line up. The VM's opcode space is fixed at generation time (see
  // buildOpcodeMap: always exactly 63 distinct pop->semantic entries, one per
  // semantic id 1..63, regardless of program size), so checking the map has
  // exactly 63 entries -- each a unique, in-range semantic id -- is a real
  // invariant here, not a program-specific count.
  // Reference + dense-size snapshot taken once, right after the payload
  // tables are populated (W/C/R/D/M are only ever mutated in place
  // afterwards -- including by _corrupt() -- never resized or rebound to a
  // new table), so comparing against it later can never false-positive on a
  // legitimate run.
  const memoryRefsLua = protectedMode
    ? `local _mem_ref_W,_mem_ref_C,_mem_ref_R,_mem_ref_D,_mem_ref_M=W,C,R,D,M
local _mem_w_n,_mem_c_n=#W,#C`
    : "";

  const modularRuntimeLua = protectedMode
    ? `local function _vxc_modules_check()
local function _opcodes()
if type(M)~="table" then B("module:opcodes") end
local n,seen=0,{}
for k,v in pairs(M) do
if type(k)~="number" or type(v)~="number" or v<1 or v>63 or seen[v] then B("module:opcodes") end
seen[v]=true
n=n+1
end
if n~=63 then B("module:opcodes") end
return true
end
local function _payload()
if type(W)~="table" or type(C)~="table" then B("module:payload") end
return true
end
local function _instructions()
if type(W)~="table" or type(R)~="table" or #W~=#R then B("module:instructions") end
return true
end
local function _runtime()
if W~=_mem_ref_W or C~=_mem_ref_C or R~=_mem_ref_R or D~=_mem_ref_D or M~=_mem_ref_M then
B("module:runtime")
end
if #W~=_mem_w_n or #C~=_mem_c_n then B("module:runtime") end
return true
end
return _opcodes() and _payload() and _instructions() and _runtime()
end`
    : "";

  const guardCalls = [];
  if (protectedMode) {
    guardCalls.push("_vxc_modules_check()");
    if (config.antiHook) guardCalls.push("if _vxc_guard then _vxc_guard() end");
    if (config.executorCheck) guardCalls.push("if _vxc_executorcheck then _vxc_executorcheck() end");
    if (config.antiDebug) {
      // Full env suite at run entry: debug + timing + NaN + GUID + env-log (+ AT-V2 if enabled)
      guardCalls.push("if _vxc_envscan then _vxc_envscan() elseif _vxc_dbg then _vxc_dbg() end");
    } else if (config.antiTamperV2) {
      // AT-V2 alone when antiDebug is off
      guardCalls.push("if _vxc_anti_tamper_v2 then pcall(_vxc_anti_tamper_v2) end");
    }
    if (
      config.requireGame ||
      config.lockPlace.length > 0 ||
      config.lockUser.length > 0
    ) {
      guardCalls.push("if _vxc_lock then _vxc_lock(E and E.game) end");
    }
    if (config.autoKick) {
      guardCalls.push("if _vxc_maybeFail then _vxc_maybeFail() end");
    }
  }
  if (protectedMode && config.trapProtection) {
    guardCalls.push(
      trapCheckIdent
        ? `if ${trapCheckIdent} and not ${trapCheckIdent}() then if _vxc_mark then _vxc_mark(91) end error("VXC trap integrity validation failed",0) end`
        : 'if false then error("VXC trap integrity validation failed",0) end'
    );
  }
  const runGuardLua = guardCalls.join("\n");

  const recheckParts = [];
  if (protectedMode) {
    recheckParts.push("if vcount%((SK%29)+37)==0 then _vxc_modules_check() end");
  }
  if (protectedMode && config.antiHook) {
    recheckParts.push("if vcount%((SK%11)+13)==0 and _vxc_guard then _vxc_guard() end");
  }
  if (protectedMode && config.executorCheck) {
    recheckParts.push("if vcount%((SK%7)+17)==0 and _vxc_executorcheck then _vxc_executorcheck() end");
  }
  if (protectedMode && config.antiDebug) {
    // Stagger heavy checks so they don't all run on the same tick.
    recheckParts.push("if vcount%((SK%17)+19)==0 and _vxc_dbg then _vxc_dbg() end");
    recheckParts.push("if vcount%((SK%23)+29)==0 and _vxc_timing then _vxc_timing() end");
    recheckParts.push("if vcount%((SK%19)+31)==0 and _vxc_nancheck then _vxc_nancheck() end");
    recheckParts.push("if vcount%((SK%37)+41)==0 and _vxc_guidcheck then _vxc_guidcheck() end");
    recheckParts.push("if vcount%((SK%13)+37)==0 and _vxc_envlog then _vxc_envlog() end");
  }
  if (protectedMode && config.antiTamperV2) {
    // Heavy AT-V2 suite (task/signal/Drawing/debug probes) runs less often.
    recheckParts.push("if vcount%((SK%43)+53)==0 and _vxc_anti_tamper_v2 then pcall(_vxc_anti_tamper_v2) end");
  }
  if (protectedMode && config.autoKick) {
    recheckParts.push("if _vxc_maybeFail then _vxc_maybeFail() end");
  }
  if (protectedMode && config.trapProtection && trapCheckIdent) {
    recheckParts.push(
      `if vcount%((SK%31)+43)==0 and ${trapCheckIdent} and not ${trapCheckIdent}() then if _vxc_mark then _vxc_mark(92) end error("VXC trap integrity validation failed",0) end`
    );
  }
  const recheckLua = recheckParts.join("\n");

  // Encode selected integrity lanes as a compact, indirect opcode program.
  // The numeric opcodes are build-specific; the dispatcher is deliberately
  // limited to checks that need only the VM's private state and tables.
  const vmGuardCodes = {
    map: 101 + (program.salt % 701),
    chain: 907 + (program.salt % 701),
    state: 1609 + (program.salt % 701)
  };
  const vmGuardLua = protectedMode
    ? `local _vxc_vm_ops={
[${vmGuardCodes.map}]=function()
local n,seen,sum=0,{},0
for k,v in pairs(M) do
if type(k)~="number" or k%1~=0 or type(v)~="number" or v%1~=0 or v<1 or v>63 or seen[v] then B("vm:opcode-map") end
seen[v]=true n=n+1 sum=(sum+k*31+v*17)%4294967296
end
if n~=63 or sum~=MH then B("vm:opcode-map-seal") end
return true
end,
[${vmGuardCodes.chain}]=function()
if K~=CH then B("vm:chain") end
return true
end,
[${vmGuardCodes.state}]=function()
return _state_check()
end}
local _vxc_vm_program={${vmGuardCodes.chain},${vmGuardCodes.state},${vmGuardCodes.map}}
local function _vxc_vm_dispatch(op)
local lane=_vxc_vm_ops[op]
if type(lane)~="function" then B("vm:unknown-opcode") end
return lane()
end`
    : `local _vxc_vm_program={0,0,0}
local function _vxc_vm_dispatch(op)
return _state_check()
end`;

  const makeHeartbeatLua = protectedMode ? "heartbeat()" : "";

  const authBlock = onlineAuth
    ? `local VXC_AUTH_URL=@@AUTHURL@@
local VXC_AUTH_TICKET=@@AUTHTICKET@@
local function vxc_online_authorize()
  if type(VXC_AUTH_URL)~="string" or VXC_AUTH_URL=="" or type(VXC_AUTH_TICKET)~="string" or VXC_AUTH_TICKET=="" then error("VXC: online authorization configuration missing",0) end
  local ok,result=pcall(function()
    local gameObject=game
    if gameObject==nil then error("game unavailable") end
    local http=gameObject:GetService("HttpService")
    local requestBody=http:JSONEncode({ticket=VXC_AUTH_TICKET})
    local response
    local transport=nil
    if type(E)=="table" then transport=E.request or E.http_request end
    if type(transport)=="function" then
      response=transport({
        Url=VXC_AUTH_URL,
        Method="POST",
        Headers={ ["Content-Type"]="application/json" },
        Body=requestBody
      })
      if type(response)~="table" or type(response.Body)~="string" then error("authorization request rejected") end
      if response.StatusCode~=nil and response.StatusCode~=200 then error("authorization HTTP status rejected") end
      if response.Success==false then error("authorization request rejected") end
    else
      response=http:RequestAsync({
        Url=VXC_AUTH_URL,
        Method="POST",
        Headers={ ["Content-Type"]="application/json" },
        Body=requestBody
      })
      if type(response)~="table" or response.Success~=true or type(response.Body)~="string" then error("authorization request rejected") end
    end
    local decoded=http:JSONDecode(response.Body)
    if type(decoded)~="table" or decoded.valid~=true then error("authorization ticket invalid or expired") end
    return true
  end)
  if not ok or result~=true then error("VXC online authorization failed: "..tostring(result),0) end
  return true
end
`
    : "";

  // Outer surface is intentionally thin: env capture + optional online auth
  // only. Protection system (prologue, trap, anti-dump cleanup coordination)
  // activates inside vx_run *after* the payload is decoded so the guards
  // observe post-decode VM state (protect → encode → decode flow).
  const template = `-- VXC-V10-PROTECT-ENCODE-DECODE | VXC-WORD-INSN-10
@@AUTHBLOCK@@
local E
do
local list={}
local function add(t)
if type(t)=="table" then list[#list+1]=t end
end
pcall(function()
if type(getgenv)=="function" then add(getgenv()) end
end)
pcall(function()
if type(getfenv)=="function" then add(getfenv(0)) end
end)
pcall(function()
if type(getfenv)=="function" then add(getfenv(1)) end
end)
pcall(function()
if type(getfenv)=="function" then add(getfenv()) end
end)
pcall(function()
if type(_ENV)=="table" then add(_ENV) end
end)
add(_G)
E=list[1] or _G
for i=1,#list do
local t=list[i]
if t.game~=nil or t.Game~=nil then
E=t
break
end
end
if E.game==nil and type(_G)=="table" and _G.game~=nil then
E=_G
end
end
local function vx_run(...)
@@AUTHGATE@@
@@V2BLOCK@@
local _vxc_v2_failed=false
local Z,H,C,W,M,R,D,T,MH,CH,CH2,PF,PT,NONE,Q,QB
local pc=1
local K=0
local SK=0
-- Session gate: decoder/payload only live while vx_run is active.
local _armed=false
local _decode_ok=false
local _tok_n=0
local _check_n=0
local _state_stamp=0
local _flow_stack,_flow_serial,_flow_stamp={},0,0
local function _wipe()
if type(W)=="table" then for i=1,#W do W[i]=0 end end
if type(C)=="table" then for i=1,#C do C[i]={0} end end
if type(R)=="table" then for i=1,#R do R[i]=0 end end
if type(D)=="table" then for i=1,#D do D[i]=0 end end
if type(Q)=="table" then for i=1,#Q do Q[i]=0 end end
if type(T)=="table" then for k in pairs(T) do T[k]=nil end end
if type(M)=="table" then for k in pairs(M) do M[k]=nil end end
Z,H,MH,CH,CH2,PF,PT,SK=0,0,0,0,0,0,0,0
K=0
pc=1
_armed=false
_decode_ok=false
_tok_n=0
_check_n=0
_state_stamp=0
for i=#_flow_stack,1,-1 do _flow_stack[i]=nil end
_flow_serial=0
_flow_stamp=0
end
local function u32(n)
return n%4294967296
end
-- Compact keyed 32-bit ARX-style mixer. This is an integrity checksum,
-- not a cryptographic substitute for a server-held MAC key.
local function keyedSeed(key,salt)
local x=u32(key*65599+salt*257+0x2f1b)
x=u32(x*33+key*17+salt*13+101)
x=u32(x*257+0x9e3779b1)
return x
end
local function keyedStep(chain,key,pop,arg,index)
local x=u32(chain+key*65599+index*257+pop*131+arg*17)
x=u32(x*65599+key+pop*97+11)
x=u32(x*33+arg+index*17+29)
x=u32(x*257+key*19+0x2f1b)
return x
end
local function bxor(a,b)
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
-- 1) Decode payload first (anti-dump cleanup runs at end of unpack when enabled).
@@PAYLOAD@@
@@MEMREFS@@
K=(Z*7+0x2f1b)%4294967296
-- 2) Activate protection system inside the decode session so guards bind to
-- post-decode tables / state (compatible with one-shot payload cleanup).
@@PROLOGUE@@
local function _corrupt()
-- Silent full-state corruption (no descriptive error, no oracle).
if type(W)=="table" then
for i=1,#W do W[i]=((W[i] or 0)+i*17+pc+SK)%4294967296 end
end
if type(C)=="table" then
for i=1,#C do
local raw=C[i]
if type(raw)=="table" then
for j=1,#raw do raw[j]=(raw[j]+j+SK)%256 end
end
end
end
if type(R)=="table" then for i=1,#R do R[i]=((R[i] or 0)+SK+i)%4294967296 end end
if type(D)=="table" then for i=1,#D do D[i]=((D[i] or 0)+SK*3+i)%4294967296 end end
T={}
if type(M)=="table" then for k in pairs(M) do M[k]=((M[k] or 0)+1)%64 end end
K=(K+SK+pc*13)%4294967296
H=(H+SK)%32768
CH=(CH+SK*7)%4294967296
MH=(MH+SK*11)%4294967296
end
_vxc_corrupt=_corrupt
if type(_vxc_at_bind)=="function" then _vxc_at_bind() end
-- Parser errors must always stop parsing. Soft-fail is only valid after a
-- complete AST exists; otherwise parse_atom/parse_stat can return nil and
-- later code crashes while indexing node.k.
local _vxc_parsing=false
local function B(m)
if not _vxc_parsing and _vxc_soft and _vxc_mark then
local code=type(m)=="number" and m or (type(m)=="string" and #m or 1)
_vxc_mark(code)
_corrupt()
if _vxc_maybeFail then _vxc_maybeFail() end
return
end
error("@@EPREFIX@@"..tostring(m),0)
end
-- Runtime state seal: covers the VM cursor and execution-chain state. It is
-- committed only at legitimate parser transitions (never while a startup
-- guard could still be silently folding poison into K/CH), then checked at
-- read and periodic execution boundaries. (_state_stamp is declared earlier,
-- alongside the other session-reset locals, so _wipe() can reset it too.)
local function _state_value()
local x=u32(SK*65599+Z*257+pc*131+_tok_n*17+K*3+CH)
x=u32(x*33+pc*7+_tok_n*11+K%65521)
return x
end
local function _state_commit()
_state_stamp=_state_value()
end
local function _state_check()
if type(_state_stamp)~="number" or _state_stamp==0 or _state_stamp~=_state_value() then
B("guard:runtime-state")
return false
end
return true
end
-- No plaintext cache: each decode is ephemeral (P2: remove string table dump surface).
-- Every payload word's operand points at a "recipe" cell, never directly at a
-- literal: [n:u8][idx1:u16 LE]...[idxN:u16 LE], naming (shuffled, 1-based)
-- fragment-cell indices. Recipe and fragment cells use separate keystream
-- domains, and the recipe binds itself to the expected token semantic, so
-- no single cell in the table -- recipe or fragment -- ever holds a complete
-- literal on its own.
local function _unseal_cell(i,domain)
local raw=C[i]
if raw==nil or type(raw)~="table" or T[i] then B("cell-state") return "" end
local key=u32(Z*i+2654435769+(domain or 0)*2246822519)
local out={}
for j=1,#raw do
key=u32(key*1664525+1013904223+(j-1))
out[j]=string.char(bxor(raw[j],key%256))
end
return table.concat(out)
end
local function G(i,expectedSemantic)
if not _armed then
_corrupt()
if _vxc_mark then _vxc_mark(41) end
return ""
end
local recipe=_unseal_cell(i,1)
local recipeSemantic=string.byte(recipe,1)
local n=string.byte(recipe,2)
if recipeSemantic==nil or recipeSemantic~=expectedSemantic or n==nil or n<1 or #recipe~=(2+n*2) then B("cell-type") return "" end
local fidx={}
local pos=3
for k=1,n do
local lo=string.byte(recipe,pos)
local hi=string.byte(recipe,pos+1)
if lo==nil or hi==nil then B("cell-state") return "" end
fidx[k]=lo+hi*256
pos=pos+2
end
local parts={}
for k=1,n do
parts[k]=_unseal_cell(fidx[k],2)
end
local decoded=table.concat(parts)
-- Consume the recipe cell and every fragment cell it referenced; keep only
-- their integrity state, not ciphertext.
C[i]={}
T[i]=true
for k=1,n do
C[fidx[k]]={}
T[fidx[k]]=true
end
return decoded
end
-- VXC MULTI-LAYER INTEGRITY RUNTIME 10.2
-- Independent instruction, payload, opcode-map, block, and cross-layer
-- fingerprint validation. IMPORTANT: never decrypt cells here (no G()).
-- Raw digest only — otherwise check() becomes a free plaintext dump oracle.
-- All mixes are pure u32 arithmetic and MUST match the exporter.
local function _mac15(pop,arg,index,salt)
local x=u32(salt+index*131+pop*17+arg*3)
x=u32(x*33+7)
x=u32(x*65599+salt*257+index*19+0x2f1b)
x=u32(x*33+pop*131+arg*17+101)
x=u32(x*257+index*71+salt*13+29)
return x%32768
end
local function _wordSeal32(pop,arg,index,salt)
local x=u32(salt+index*65599+pop*257+arg*17+0x51ed)
x=u32(x*33+17)
x=u32(x*65599+salt*131+index*29+0x27d4eb2d)
x=u32(x*33+pop*97+arg*11+index+29)
x=u32(x*257+salt*19+0x2f1b)
return x
end
local function _cellSeal32(raw,index,salt)
local x=u32(salt+index*97+0x51ed)
for j=1,#raw do
local b=raw[j]
x=u32(x*33+b+j*17)
x=u32(x*257+index*13+(j-1)*31+11)
end
x=u32(x*65599+salt*19+index*7+0x2f1b)
return x
end
local function _mapSeal32()
local keys={}
for k in pairs(M) do keys[#keys+1]=k end
table.sort(keys)
local x=u32(0x9e3779b9)
for i=1,#keys do
local k=keys[i]
local v=M[k]
x=u32(x*33+k*31+v*17)
x=u32(x*257+k*13+v*19+11)
end
x=u32(x*65599+0x2f1b)
return x
end
local function _programFingerprint(chainBuild,chainBuild2)
local x=u32(0xa511e9b3)
x=u32(x*33+Z)
x=u32(x*65599+H+0x2f1b)
x=u32(x*33+MH+17)
x=u32(x*257+chainBuild+29)
x=u32(x*33+(chainBuild2 or 0)+47)
x=u32(x*257+(PT or 0)+61)
x=u32(x*33+#W*131+#C*17+0x51ed)
x=u32(x*65599+Z*19+11)
return x
end
-- Pre-session payload table tag (must run before R/D are session-folded).
local function _verify_payload_tag()
if type(PT)~="number" or type(R)~="table" or type(D)~="table" or type(Q)~="table" then B("guard:payload-tag-missing") end
local x=u32(Z*0x9e3779b9+0xa511e9b3)
for i=1,#R do x=u32(x*33+R[i]+i*17) end
x=u32(x*65599+#R*131+0x2f1b)
for i=1,#D do x=u32(x*33+D[i]+i*19) end
x=u32(x*257+#D*97+29)
for i=1,#Q do x=u32(x*33+Q[i]+i*23) end
x=u32(x*65599+MH+0x51ed)
if x~=PT then B("guard:payload-tag") end
return true
end
local function keyedSeed2(key,salt)
local x=u32(key*65521+salt*193+0x51ed)
x=u32(x*37+key*19+salt*11+131)
x=u32(x*263+0x27d4eb2d)
return x
end
local function keyedStep2(chain,key,pop,arg,index)
local x=u32(chain+key*65521+index*211+pop*149+arg*83)
x=u32(x*65521+key+pop*101+23)
x=u32(x*37+arg+index*19+31)
x=u32(x*263+key*23+0x51ed)
return x
end
local function check()
_check_n=_check_n+1
if not _armed then
-- Unarmed integrity probe = dump tooling. Poison + wipe, do not report clean OK.
if _vxc_mark then _vxc_mark(42) end
_wipe()
B("guard:session")
return
end
if not _decode_ok then B("guard:decode-gate") end
local n=#W
if type(PF)~="number" then B("guard:fingerprint-missing") end
if type(CH2)~="number" then B("guard:chain2-missing") end
if _mac15(0,n,0,Z)~=H then B("guard:header") end
if n<=0 or n>50000 then B("guard:word-count") end
if type(C)~="table" or type(W)~="table" or type(M)~="table" or type(R)~="table" or type(D)~="table" or type(T)~="table" then B("guard:tables") end
if #R~=n or #D~=#C then B("guard:manifest-size") end
local mapCount,mapSeen=0,{}
for k,v in pairs(M) do
if type(k)~="number" or k%1~=0 or type(v)~="number" or v%1~=0 or v<1 or v>63 or mapSeen[v] then B("guard:map-entry") end
mapSeen[v]=true
mapCount=mapCount+1
end
if mapCount~=63 then B("guard:map-cardinality") end
if _mapSeal32()~=MH then B("guard:map-integrity") end
-- Reconstruct build-time dual chains for PF; session chains vs CH/CH2.
local buildChain=u32(Z*7+0x2f1b+0x9e3779b1)
local buildChain2=u32(Z*11+0x51ed+0x27d4eb2d)
local chain=keyedSeed(SK,Z)
local chain2=keyedSeed2(SK,Z)
for i=1,n do
local w=W[i]
if type(w)~="number" or w<0 or w%1~=0 then B("guard:word-type") end
local mac=w%32768
local t=math.floor(w/32768)
local a=t%262144
local pop=math.floor(t/262144)
if M[pop]==nil then B("guard:opcode") end
if a~=NONE and (a<1 or a>#C or a%1~=0) then B("guard:operand") end
if mac~=_mac15(pop,a,i-1,Z) then B("guard:word-integrity") end
local secondary=_wordSeal32(pop,a,i-1,Z)
secondary=u32(secondary+SK*65599+i*257)
if R[i]~=secondary then B("guard:word-seal") end
local bx=u32(buildChain+Z+(i-1)*193+pop*131+a*71+11)
bx=u32(bx*33+101)
bx=u32(bx*65599+Z*257+pop*17+0x2f1b)
bx=u32(bx*33+pop+7)
bx=u32(bx*33+a+13)
buildChain=u32(bx*257+(i-1)*19+29)
local bx2=u32(buildChain2+Z*3+(i-1)*211+pop*149+a*83+23)
bx2=u32(bx2*37+131)
bx2=u32(bx2*65521+Z*193+a*29+0x51ed)
bx2=u32(bx2*37+pop+19)
bx2=u32(bx2*41+a+31)
buildChain2=u32(bx2*263+(i-1)*23+43)
chain=keyedStep(chain,SK,pop,a,i-1)
chain2=keyedStep2(chain2,SK,pop,a,i-1)
end
if chain~=CH then B("guard:chain") end
if chain2~=CH2 then B("guard:chain2") end
if _programFingerprint(buildChain,buildChain2)~=PF then B("guard:fingerprint") end
for i=1,#C do
local raw=C[i]
if type(raw)~="table" then B("guard:cell-shape") end
if T[i] then
if #raw~=0 then B("guard:cell-consumed") end
else
for j=1,#raw do
local b=raw[j]
if type(b)~="number" or b<0 or b>255 or b%1~=0 then B("guard:cell-byte") end
end
local digest=_cellSeal32(raw,i,Z)
digest=u32(digest+SK*97+i*51)
if D[i]~=digest then B("guard:cell-seal") end
end
end
if type(Q)~="table" or type(QB)~="number" or QB<1 then B("guard:block-tables") end
if #Q~=math.ceil(#D/QB) then B("guard:block-count") end
for block=1,#Q do
local first=(block-1)*QB+1
local last=math.min(first+QB-1,#D)
local digest=u32(Z+block*193+0x71a92)
for i=first,last do
local base=u32(D[i]-SK*97-i*51)
digest=u32(digest*33+base*17+i*31)
digest=u32(digest*257+block*13+i*19+11)
end
digest=u32(digest*65599+Z*29+block*7+0x2f1b)
if Q[block]~=digest then B("guard:block-seal") end
end
for k in pairs(Q) do
if type(k)~="number" or k%1~=0 or k<1 or k>#Q then B("guard:block-index") end
end
for k,v in pairs(T) do
if type(k)~="number" or k%1~=0 or k<1 or k>#C or v~=true then B("guard:cell-state") end
end
for k in pairs(W) do
if type(k)~="number" or k%1~=0 or k<1 or k>n then B("guard:word-index") end
end
for k in pairs(C) do
if type(k)~="number" or k%1~=0 or k<1 or k>#C then B("guard:cell-index") end
end
return true
end
@@MODULECHECK@@
@@VMGUARD@@
@@V2C_CHECK@@
local function heartbeat()
if not _armed then return end
local n=#W
if _mac15(0,n,0,Z)~=H then B("hb:header") end
-- Keyed chain: running K must match CH after session fold applied at arm.
_vxc_vm_dispatch(_vxc_vm_program[1])
_vxc_vm_dispatch(_vxc_vm_program[2])
end
local vcount=0
local RECHECK_EVERY=(Z%29)+23
local function periodic_recheck()
heartbeat()
vcount=vcount+1
if vcount%RECHECK_EVERY==0 then
_vxc_vm_dispatch(_vxc_vm_program[3])
@@V2C_PERIODIC@@
-- Re-roll interval so guard cadence is not a stable signature.
RECHECK_EVERY=((RECHECK_EVERY*33+SK+vcount*7)%29)+17
end
@@RECHECK@@
end
local sem,arg,txt
local nsem,narg,ntxt
local loop_depth=0
local vararg_ok=true
local depth=0
local read_tok,pull
local parse_block,parse_stat,parse_expr,parse_explist
local parse_name,parse_funcbody,parse_prefix,apply_suffix
local parse_args,parse_table,parse_ifexp,parse_atom
local SELF=string.char(115,101,108,102)
read_tok=function()
if not _armed or not _decode_ok then
_corrupt()
if _vxc_mark then _vxc_mark(44) end
return @@EOF@@,NONE,nil
end
_vxc_vm_dispatch(_vxc_vm_program[2])
_tok_n=_tok_n+1
-- Dump scripts typically linear-scan every word without parser interleaving.
-- Legitimate parse also scans linearly, so we only trip on extreme multiples
-- of program size (re-scan / repeated dump loops).
local _wn=#W
if _wn>0 and _tok_n>_wn*2+8 then
if _vxc_mark then _vxc_mark(45) end
_wipe()
return @@EOF@@,NONE,nil
end
if pc>#W then
if K~=CH then B("chain-runtime") end
_state_commit()
return @@EOF@@,NONE,nil
end
local w=W[pc]
local mac=w%32768
local t=(w-mac)/32768
local a=t%262144
local pop=(t-a)/262144
local idx=pc-1
-- Must use the same multi-round MAC as macOf/_mac15 at pack time.
if mac~=_mac15(pop,a,idx,Z) then B("mac") end
local s=M[pop]
if s==nil then B("op") end
K=keyedStep(K,SK,pop,a,idx)
pc=pc+1
_state_commit()
local text=nil
if a~=NONE then text=G(a,s) end
return s,a,text
end
-- Control-flow integrity: tracks parser block entry/exit alongside the
-- token cursor. This validates parser consistency, not a cryptographic
-- barrier against an attacker who can rewrite the generated VM.
-- (_flow_stack/_flow_serial/_flow_stamp are declared earlier, alongside the
-- other session-reset locals, so _wipe() can reset them too.)
local function _flow_value()
local x=u32(SK*65599+Z*257+pc*131+_tok_n*17+#_flow_stack*313+_flow_serial*97)
x=u32(x*33+(sem or 0)*7+(arg or 0)*11+K%65521)
for i=1,#_flow_stack do
local f=_flow_stack[i]
x=u32(x*257+f.id*31+f.kind*17+f.start*7+i*13)
end
return x
end
local function _flow_commit()
_flow_stamp=_flow_value()
end
local function _flow_check()
if type(_flow_stamp)~="number" or _flow_stamp~=_flow_value() then
B("guard:control-flow-state")
return false
end
return true
end
local function _flow_enter(kind)
_flow_check()
if type(kind)~="number" or kind%1~=0 or kind<1 or kind>9 or #_flow_stack>=256 then
B("guard:control-flow-entry")
end
_flow_serial=_flow_serial+1
_flow_stack[#_flow_stack+1]={id=_flow_serial,kind=kind,start=pc}
_flow_commit()
return _flow_serial
end
local function _flow_leave(kind)
_flow_check()
local f=_flow_stack[#_flow_stack]
if not f or f.kind~=kind or pc<f.start then
B("guard:control-flow-exit")
end
_flow_stack[#_flow_stack]=nil
_flow_commit()
end
pull=function()
_flow_check()
sem,arg,txt=nsem,narg,ntxt
nsem,narg,ntxt=read_tok()
_flow_commit()
end
local function is_stop(list)
for i=1,#list do
if sem==list[i] then return true end
end
return false
end
local function guard()
if sem==@@EXPORT@@ or sem==@@COLON2@@ or sem==@@ARROW@@ then B("unsupported") end
end
parse_name=function()
if sem~=@@IDENT@@ then B("name") end
local n=txt
pull()
return n
end
parse_explist=function()
local list={parse_expr(1)}
while sem==@@COMMA@@ do
pull()
list[#list+1]=parse_expr(1)
end
return list
end
parse_funcbody=function()
if sem~=@@LPAREN@@ then B("paren") end
pull()
local params={}
local vararg=false
local seen={}
local function addp(name)
if seen[name] then B("param") end
seen[name]=true
params[#params+1]=name
end
if sem~=@@RPAREN@@ then
if sem==@@DOT3@@ then
vararg=true
pull()
else
addp(parse_name())
while sem==@@COMMA@@ do
pull()
if sem==@@DOT3@@ then
vararg=true
pull()
break
end
addp(parse_name())
end
end
end
if sem~=@@RPAREN@@ then B("paren") end
pull()
local saved_loop=loop_depth
local saved_va=vararg_ok
loop_depth=0
vararg_ok=vararg
local body=parse_block({@@END@@},2)
loop_depth=saved_loop
vararg_ok=saved_va
if sem~=@@END@@ then B("end") end
pull()
return params,vararg,body
end
parse_args=function()
if sem==@@LPAREN@@ then
pull()
local list={}
if sem~=@@RPAREN@@ then list=parse_explist() end
if sem~=@@RPAREN@@ then B("paren") end
pull()
return list
elseif sem==@@LBRACE@@ then
return {parse_table()}
elseif sem==@@STRING@@ then
local node={k=124,n=txt}
pull()
return {node}
end
B("args")
end
apply_suffix=function(e)
while true do
if sem==@@DOT@@ then
pull()
if sem~=@@IDENT@@ then B("name") end
local n=txt
pull()
e={k=133,e=e,n=n}
elseif sem==@@LBRACK@@ then
pull()
local ix=parse_expr(1)
if sem~=@@RBRACK@@ then B("bracket") end
pull()
e={k=132,e=e,i=ix}
elseif sem==@@COLON@@ then
pull()
if sem~=@@IDENT@@ then B("name") end
local n=txt
pull()
e={k=130,e=e,n=n,a=parse_args()}
elseif sem==@@LPAREN@@ or sem==@@LBRACE@@ or sem==@@STRING@@ then
e={k=129,f=e,a=parse_args()}
else
break
end
end
return e
end
parse_prefix=function()
local e
if sem==@@LPAREN@@ then
pull()
e=parse_expr(1)
if sem~=@@RPAREN@@ then B("paren") end
pull()
elseif sem==@@IDENT@@ or sem==@@TYPE@@ then
e={k=125,n=txt}
pull()
else
B("prefix")
end
return apply_suffix(e)
end
parse_table=function()
if sem~=@@LBRACE@@ then B("brace") end
pull()
local fields={}
while sem~=@@RBRACE@@ do
if sem==@@EOF@@ then B("brace") end
if sem==@@LBRACK@@ then
pull()
local key=parse_expr(1)
if sem~=@@RBRACK@@ then B("bracket") end
pull()
if sem~=@@ASSIGN@@ then B("assign") end
pull()
fields[#fields+1]={k=2,key=key,val=parse_expr(1)}
elseif sem==@@IDENT@@ and nsem==@@ASSIGN@@ then
local key={k=124,n=txt}
pull()
pull()
fields[#fields+1]={k=2,key=key,val=parse_expr(1)}
else
fields[#fields+1]={k=1,val=parse_expr(1)}
end
if sem==@@COMMA@@ or sem==@@SEMI@@ then
pull()
elseif sem~=@@RBRACE@@ then
B("table")
end
end
pull()
return {k=128,f=fields}
end
parse_ifexp=function()
pull()
local arms={}
while true do
local c=parse_expr(1)
if sem~=@@THEN@@ then B("then") end
pull()
local v=parse_expr(1)
arms[#arms+1]={c=c,v=v}
if sem==@@ELSEIF@@ then pull() else break end
end
if sem~=@@ELSE@@ then B("else") end
pull()
return {k=135,a=arms,e=parse_expr(1)}
end
parse_atom=function()
if sem==@@NIL@@ then
pull()
return {k=121}
elseif sem==@@FALSE@@ or sem==@@TRUE@@ then
local b=sem==@@TRUE@@
pull()
return {k=122,n=b}
elseif sem==@@NUMBER@@ then
local n=tonumber(txt)
if n==nil then B("number") end
pull()
return {k=123,n=n}
elseif sem==@@STRING@@ then
local s=txt
pull()
return {k=124,n=s}
elseif sem==@@DOT3@@ then
if not vararg_ok then B("vararg") end
pull()
return {k=134}
elseif sem==@@FUNCTION@@ then
pull()
local params,vararg,body=parse_funcbody()
return {k=131,p=params,v=vararg,b=body}
elseif sem==@@LBRACE@@ then
return parse_table()
elseif sem==@@IF@@ then
return parse_ifexp()
elseif sem==@@LPAREN@@ or sem==@@IDENT@@ or sem==@@TYPE@@ then
return parse_prefix()
end
B("expr")
end
local PREC={
[@@OR@@]=1,[@@AND@@]=2,
[@@EQ@@]=3,[@@NE@@]=3,[@@LT@@]=3,[@@GT@@]=3,[@@LE@@]=3,[@@GE@@]=3,
[@@CONCAT@@]=4,
[@@ADD@@]=5,[@@SUB@@]=5,
[@@MUL@@]=6,[@@DIV@@]=6,[@@FLOORDIV@@]=6,[@@MOD@@]=6,
[@@POW@@]=8
}
parse_expr=function(minp)
depth=depth+1
if depth>@@MAXDEPTH@@ then B("depth") end
guard()
local left
if sem==@@NOT@@ or sem==@@LEN@@ or sem==@@SUB@@ then
local op=sem
pull()
left={k=127,o=op,e=parse_expr(8)}
else
left=parse_atom()
end
while true do
local p=PREC[sem]
if p==nil or p<minp then break end
local op=sem
pull()
local nxt=p+1
if op==@@POW@@ or op==@@CONCAT@@ then nxt=p end
left={k=126,o=op,l=left,r=parse_expr(nxt)}
end
depth=depth-1
return left
end
local function lvalue(node)
return node.k==125 or node.k==133 or node.k==132
end
parse_block=function(stops,flowKind)
flowKind=flowKind or 1
_flow_enter(flowKind)
local stats={}
while not is_stop(stops) do
if sem==@@EOF@@ then B("eof") end
guard()
if sem==@@SEMI@@ then
pull()
else
local st=parse_stat()
stats[#stats+1]=st
if st.k==111 then
if sem==@@SEMI@@ then pull() end
if not is_stop(stops) then B("return") end
break
end
end
end
_flow_leave(flowKind)
return {k=101,s=stats}
end
parse_stat=function()
guard()
if sem==@@LOCAL@@ then
pull()
if sem==@@FUNCTION@@ then
pull()
local name=parse_name()
local params,vararg,body=parse_funcbody()
return {k=115,n=name,p=params,v=vararg,b=body}
end
local names={parse_name()}
while sem==@@COMMA@@ do
pull()
names[#names+1]=parse_name()
end
local exprs={}
if sem==@@ASSIGN@@ then
pull()
exprs=parse_explist()
end
return {k=102,n=names,e=exprs}
end
if sem==@@FUNCTION@@ then
pull()
local path={parse_name()}
while sem==@@DOT@@ do
pull()
path[#path+1]=parse_name()
end
local method=nil
if sem==@@COLON@@ then
pull()
method=parse_name()
end
local params,vararg,body=parse_funcbody()
if method then
for i=1,#params do
if params[i]==SELF then B("param") end
end
local np={SELF}
for i=1,#params do np[#np+1]=params[i] end
params=np
end
return {k=114,path=path,method=method,p=params,v=vararg,b=body}
end
if sem==@@IF@@ then
pull()
local arms={}
while true do
local cond=parse_expr(1)
if sem~=@@THEN@@ then B("then") end
pull()
local body=parse_block({@@ELSE@@,@@ELSEIF@@,@@END@@},3)
arms[#arms+1]={c=cond,b=body}
if sem==@@ELSEIF@@ then pull() else break end
end
local elsebody=nil
if sem==@@ELSE@@ then
pull()
elsebody=parse_block({@@END@@},4)
end
if sem~=@@END@@ then B("end") end
pull()
return {k=105,a=arms,e=elsebody}
end
if sem==@@WHILE@@ then
pull()
local cond=parse_expr(1)
if sem~=@@DO@@ then B("do") end
pull()
loop_depth=loop_depth+1
local body=parse_block({@@END@@},5)
loop_depth=loop_depth-1
if sem~=@@END@@ then B("end") end
pull()
return {k=106,c=cond,b=body}
end
if sem==@@REPEAT@@ then
pull()
loop_depth=loop_depth+1
local body=parse_block({@@UNTIL@@},6)
loop_depth=loop_depth-1
if sem~=@@UNTIL@@ then B("until") end
pull()
local cond=parse_expr(1)
return {k=107,b=body,c=cond}
end
if sem==@@FOR@@ then
pull()
local names={parse_name()}
if sem==@@ASSIGN@@ then
pull()
local init=parse_expr(1)
if sem~=@@COMMA@@ then B("comma") end
pull()
local limit=parse_expr(1)
local step=nil
if sem==@@COMMA@@ then
pull()
step=parse_expr(1)
end
if sem~=@@DO@@ then B("do") end
pull()
loop_depth=loop_depth+1
local body=parse_block({@@END@@},7)
loop_depth=loop_depth-1
if sem~=@@END@@ then B("end") end
pull()
return {k=108,n=names[1],i=init,l=limit,s=step,b=body}
end
while sem==@@COMMA@@ do
pull()
names[#names+1]=parse_name()
end
if sem~=@@IN@@ then B("in") end
pull()
local exprs=parse_explist()
if sem~=@@DO@@ then B("do") end
pull()
loop_depth=loop_depth+1
local body=parse_block({@@END@@},8)
loop_depth=loop_depth-1
if sem~=@@END@@ then B("end") end
pull()
return {k=109,n=names,e=exprs,b=body}
end
if sem==@@DO@@ then
pull()
local body=parse_block({@@END@@},9)
if sem~=@@END@@ then B("end") end
pull()
return {k=110,b=body}
end
if sem==@@RETURN@@ then
pull()
local exprs={}
if sem~=@@ELSE@@ and sem~=@@ELSEIF@@ and sem~=@@END@@ and sem~=@@UNTIL@@ and sem~=@@EOF@@ and sem~=@@SEMI@@ then
exprs=parse_explist()
end
return {k=111,e=exprs}
end
if sem==@@BREAK@@ then
if loop_depth<=0 then B("break") end
pull()
return {k=112}
end
if sem==@@CONTINUE@@ then
if loop_depth<=0 then B("continue") end
pull()
return {k=113}
end
if sem==@@LPAREN@@ or sem==@@IDENT@@ or sem==@@TYPE@@ then
local targets={parse_prefix()}
while sem==@@COMMA@@ do
pull()
targets[#targets+1]=parse_prefix()
end
if sem==@@ASSIGN@@ or sem==@@ADD_EQ@@ or sem==@@SUB_EQ@@ or sem==@@MUL_EQ@@ or sem==@@DIV_EQ@@ or sem==@@MOD_EQ@@ or sem==@@POW_EQ@@ then
for i=1,#targets do
if not lvalue(targets[i]) then B("lvalue") end
end
local compound=sem~=@@ASSIGN@@
local base=nil
if compound then
if #targets~=1 then B("assign") end
if sem==@@ADD_EQ@@ then base=@@ADD@@
elseif sem==@@SUB_EQ@@ then base=@@SUB@@
elseif sem==@@MUL_EQ@@ then base=@@MUL@@
elseif sem==@@DIV_EQ@@ then base=@@DIV@@
elseif sem==@@MOD_EQ@@ then base=@@MOD@@
elseif sem==@@POW_EQ@@ then base=@@POW@@
end
end
pull()
if compound then
return {k=103,t=targets,e={parse_expr(1)},o=base}
end
return {k=103,t=targets,e=parse_explist(),o=false}
end
if #targets~=1 then B("call") end
local c=targets[1]
if c.k~=129 and c.k~=130 then B("call") end
return {k=104,c=c}
end
-- Preserve the parser location and semantic token when a statement start
-- is not recognized. This makes runtime parser failures actionable instead
-- of collapsing every case into the opaque "stat" marker.
B("stat@"..tostring(pc-1)..":"..tostring(sem))
end
local SBR={}
local SCT={}
local SRT={}
-- Roblox Luau provides table.unpack; the fallback keeps Lua 5.1 compatible.
local _vxc_unpack=(table and table.unpack) or unpack
local function P(...)
return {n=select("#",...),...}
end
local function U(r)
return _vxc_unpack(r,1,r.n)
end
local function truthy(v)
return not (v==nil or v==false)
end
local function newscope(parent)
return {
parent=parent,
has={},
map={},
va=parent and parent.va or nil,
va_flag=parent and parent.va_flag or false
}
end
local function capture(scope)
if scope==nil then return nil end
local has={}
for k,v in pairs(scope.has) do
if v then has[k]=true end
end
return {parent=capture(scope.parent),has=has,map=scope.map}
end
local function lookup(scope,name)
local s=scope
while s do
if s.has[name] then return s.map[name] end
s=s.parent
end
return E[name]
end
local function assign_name(scope,name,value)
local s=scope
while s do
if s.has[name] then s.map[name]=value return end
s=s.parent
end
E[name]=value
end
local function declare(scope,name,value)
scope.has[name]=true
scope.map[name]=value
end
local function bin_op(op,a,b)
if op==@@ADD@@ then return a+b end
if op==@@SUB@@ then return a-b end
if op==@@MUL@@ then return a*b end
if op==@@DIV@@ then return a/b end
if op==@@FLOORDIV@@ then return a//b end
if op==@@MOD@@ then return a%b end
if op==@@POW@@ then return a^b end
if op==@@CONCAT@@ then return a..b end
if op==@@EQ@@ then return a==b end
if op==@@NE@@ then return a~=b end
if op==@@LT@@ then return a<b end
if op==@@GT@@ then return a>b end
if op==@@LE@@ then return a<=b end
if op==@@GE@@ then return a>=b end
B("bin")
end
local eval_block,eval_stat,eval_expr,eval_explist,eval_multi,eval_call,eval_method,make_fn
local function prep_slot(node,scope)
if node.k==125 then return {k=1,n=node.n} end
if node.k==133 then return {k=2,t=eval_expr(node.e,scope),n=node.n} end
if node.k==132 then return {k=3,t=eval_expr(node.e,scope),i=eval_expr(node.i,scope)} end
B("lvalue")
end
local function read_slot(slot,scope)
if slot.k==1 then return lookup(scope,slot.n) end
if slot.k==2 then return slot.t[slot.n] end
return slot.t[slot.i]
end
local function write_slot(slot,scope,value)
if slot.k==1 then assign_name(scope,slot.n,value)
elseif slot.k==2 then slot.t[slot.n]=value
else slot.t[slot.i]=value end
end
make_fn=function(proto)
return function(...)
@@MAKEHB@@
local args=P(...)
local s={
parent=proto.cap,
has={},
map={},
va=nil,
va_flag=false
}
for i=1,#proto.p do
s.has[proto.p[i]]=true
s.map[proto.p[i]]=args[i]
end
if proto.v then
local va={n=0}
for i=#proto.p+1,args.n do
va.n=va.n+1
va[va.n]=args[i]
end
s.va=va
s.va_flag=true
end
local sig=eval_block(proto.b,s)
if type(sig)=="table" and sig[1]==SRT then return U(sig[2]) end
if sig==SBR or sig==SCT then B("loop") end
end
end
eval_call=function(node,scope)
local fn=eval_expr(node.f,scope)
local args=eval_explist(node.a,scope)
return P(fn(U(args)))
end
eval_method=function(node,scope)
local obj=eval_expr(node.e,scope)
local fn=obj[node.n]
local args=eval_explist(node.a,scope)
local all={n=args.n+1}
all[1]=obj
for i=1,args.n do all[i+1]=args[i] end
return P(fn(U(all)))
end
eval_multi=function(node,scope)
if node.k==129 then return eval_call(node,scope) end
if node.k==130 then return eval_method(node,scope) end
if node.k==134 then
if not scope.va_flag then B("vararg") end
return scope.va
end
return {n=1,[1]=eval_expr(node,scope)}
end
eval_explist=function(list,scope)
local r={n=0}
if #list==0 then return r end
for i=1,#list-1 do
r.n=r.n+1
r[r.n]=eval_expr(list[i],scope)
end
local last=list[#list]
if last.k==129 or last.k==130 or last.k==134 then
local p=eval_multi(last,scope)
for i=1,p.n do
r.n=r.n+1
r[r.n]=p[i]
end
else
r.n=r.n+1
r[r.n]=eval_expr(last,scope)
end
return r
end
eval_expr=function(node,scope)
depth=depth+1
if depth>@@MAXDEPTH@@ then B("depth") end
local result
if node.k==121 then result=nil
elseif node.k==122 then result=node.n
elseif node.k==123 then result=node.n
elseif node.k==124 then result=node.n
elseif node.k==125 then result=lookup(scope,node.n)
elseif node.k==134 or node.k==129 or node.k==130 then result=eval_multi(node,scope)[1]
elseif node.k==127 then
local v=eval_expr(node.e,scope)
if node.o==@@NOT@@ then result=not v
elseif node.o==@@SUB@@ then result=-v
elseif node.o==@@LEN@@ then result=#v
else B("un") end
elseif node.k==126 then
if node.o==@@AND@@ then
local a=eval_expr(node.l,scope)
if not truthy(a) then result=a else result=eval_expr(node.r,scope) end
elseif node.o==@@OR@@ then
local a=eval_expr(node.l,scope)
if truthy(a) then result=a else result=eval_expr(node.r,scope) end
else
result=bin_op(node.o,eval_expr(node.l,scope),eval_expr(node.r,scope))
end
elseif node.k==128 then
local t={}
local idx=0
for i=1,#node.f do
local f=node.f[i]
if f.k==2 then
t[eval_expr(f.key,scope)]=eval_expr(f.val,scope)
else
local last=i==#node.f
if last and (f.val.k==129 or f.val.k==130 or f.val.k==134) then
local p=eval_multi(f.val,scope)
for j=1,p.n do idx=idx+1 t[idx]=p[j] end
else
idx=idx+1
t[idx]=eval_expr(f.val,scope)
end
end
end
result=t
elseif node.k==131 then
result=make_fn({p=node.p,v=node.v,b=node.b,cap=capture(scope)})
elseif node.k==132 then
result=eval_expr(node.e,scope)[eval_expr(node.i,scope)]
elseif node.k==133 then
result=eval_expr(node.e,scope)[node.n]
elseif node.k==135 then
result=nil
local hit=false
for i=1,#node.a do
if truthy(eval_expr(node.a[i].c,scope)) then
result=eval_expr(node.a[i].v,scope)
hit=true
break
end
end
if not hit then result=eval_expr(node.e,scope) end
else
B("expr")
end
depth=depth-1
return result
end
local function bind_func(node,scope)
local proto={p=node.p,v=node.v,b=node.b,cap=capture(scope)}
local fn=make_fn(proto)
if node.method then
local obj=lookup(scope,node.path[1])
for i=2,#node.path do obj=obj[node.path[i]] end
obj[node.method]=fn
elseif #node.path==1 then
assign_name(scope,node.path[1],fn)
else
local obj=lookup(scope,node.path[1])
for i=2,#node.path-1 do obj=obj[node.path[i]] end
obj[node.path[#node.path]]=fn
end
end
eval_stat=function(node,scope)
if node.k==102 then
local vals={n=0}
if #node.e>0 then vals=eval_explist(node.e,scope) end
for i=1,#node.n do declare(scope,node.n[i],vals[i]) end
return nil
elseif node.k==115 then
declare(scope,node.n,nil)
local fn=make_fn({p=node.p,v=node.v,b=node.b,cap=capture(scope)})
scope.map[node.n]=fn
return nil
elseif node.k==114 then
bind_func(node,scope)
return nil
elseif node.k==103 then
if node.o then
local slot=prep_slot(node.t[1],scope)
local cur=read_slot(slot,scope)
local v=eval_expr(node.e[1],scope)
write_slot(slot,scope,bin_op(node.o,cur,v))
return nil
end
local slots={}
for i=1,#node.t do slots[i]=prep_slot(node.t[i],scope) end
local vals=eval_explist(node.e,scope)
for i=1,#slots do write_slot(slots[i],scope,vals[i]) end
return nil
elseif node.k==104 then
eval_multi(node.c,scope)
return nil
elseif node.k==105 then
for i=1,#node.a do
if truthy(eval_expr(node.a[i].c,scope)) then
return eval_block(node.a[i].b,newscope(scope))
end
end
if node.e then return eval_block(node.e,newscope(scope)) end
return nil
elseif node.k==106 then
while true do
if not truthy(eval_expr(node.c,scope)) then break end
local sig=eval_block(node.b,newscope(scope))
if sig==SBR then break end
if sig~=SCT and sig~=nil then return sig end
end
return nil
elseif node.k==107 then
while true do
local s=newscope(scope)
local sig=eval_block(node.b,s)
if sig==SBR then break end
if sig~=SCT and sig~=nil then return sig end
if truthy(eval_expr(node.c,s)) then break end
end
return nil
elseif node.k==108 then
local idx=eval_expr(node.i,scope)
local limit=eval_expr(node.l,scope)
local step=1
if node.s~=nil then step=eval_expr(node.s,scope) end
if step==0 then B("step") end
while (step>0 and idx<=limit) or (step<0 and idx>=limit) do
local s=newscope(scope)
declare(s,node.n,idx)
local sig=eval_block(node.b,s)
if sig==SBR then break end
if sig~=SCT and sig~=nil then return sig end
idx=idx+step
end
return nil
elseif node.k==109 then
local pack=eval_explist(node.e,scope)
local iter,state,var=pack[1],pack[2],pack[3]
while true do
local vals=P(iter(state,var))
if vals[1]==nil then break end
var=vals[1]
local s=newscope(scope)
for i=1,#node.n do declare(s,node.n[i],vals[i]) end
local sig=eval_block(node.b,s)
if sig==SBR then break end
if sig~=SCT and sig~=nil then return sig end
end
return nil
elseif node.k==110 then
return eval_block(node.b,newscope(scope))
elseif node.k==111 then
return {SRT,eval_explist(node.e,scope)}
elseif node.k==112 then
return SBR
elseif node.k==113 then
return SCT
end
B("stat")
end
eval_block=function(block,scope)
periodic_recheck()
if _vxc_v2_failed then return {SRT,{n=0}} end
for i=1,#block.s do
if _vxc_v2_failed then return {SRT,{n=0}} end
local sig=eval_stat(block.s[i],scope)
if _vxc_v2_failed then return {SRT,{n=0}} end
if sig~=nil then return sig end
end
return nil
end
_armed=true
_decode_ok=false
_tok_n=0
_check_n=0
pc=1
-- Verify payload table tag on RAW seals before any session fold.
_verify_payload_tag()
-- Per-session key from independent runtime entropy sources.
-- tostring(table) is mixed as opaque text; no pointer format is assumed.
do
local h=u32(Z*65599+#W*257+#C*131+0x9e3779)
local function mixNumber(v,tag)
if type(v)=="number" and v==v then
local q=math.floor(math.abs(v)*1000003)
h=u32(h*65599+u32(q)+tag*257)
end
end
pcall(function() mixNumber(os.time(),1) end)
pcall(function() mixNumber(os.clock()*1000000,2) end)
pcall(function() if type(tick)=="function" then mixNumber(tick()*1000000,3) end end)
pcall(function() mixNumber(math.random()*2147483647,4) end)
pcall(function()
local ptr=tostring({})
for i=1,#ptr do h=u32(h*257+string.byte(ptr,i)+i*17) end
end)
SK=u32(h)
if SK==0 then SK=1 end
end
-- Session-fold secondary seals so static R[] alone is not enough to validate.
for i=1,#R do
R[i]=u32((R[i] or 0)+SK*65599+i*257)
end
for i=1,#D do
D[i]=u32((D[i] or 0)+SK*97+i*51)
end
-- Cell bytes stay sealed; G() mixes SK into the keystream at decrypt time.
-- Build dual session-keyed whole-stream digests; K follows executed words.
CH=keyedSeed(SK,Z)
CH2=keyedSeed2(SK,Z)
for i=1,#W do
local w=W[i]
local mac=w%32768
local t=math.floor(w/32768)
local a=t%262144
local pop=math.floor(t/262144)
CH=keyedStep(CH,SK,pop,a,i-1)
CH2=keyedStep2(CH2,SK,pop,a,i-1)
end
K=keyedSeed(SK,Z)
_decode_ok=true
@@RUNGUARD@@
check()
-- Require at least one successful full integrity pass before parse.
if type(_check_n)~="number" or _check_n<1 then B("guard:min-check") end
-- Commit the runtime-state seal only after every startup guard has run.
-- Those guards may silently fold tamper-poison into K/CH (poisonOnTamper);
-- committing before them would make the very next read_tok() contradict the
-- seal and hard-crash with "guard:runtime-state" even on an untampered run.
_state_commit()
loop_depth=0
vararg_ok=true
depth=0
-- The first token is prefetched before parse_block starts. Keep parser
-- failures hard during this read too; otherwise a soft-fail can leave
-- nsem=nil and the parser later reports the misleading stat@...:nil.
_vxc_parsing=true
nsem,narg,ntxt=read_tok()
-- Establish the control-flow seal's initial baseline before the first
-- pull() (and parse_block()'s first _flow_enter()) call _flow_check()
-- against it -- otherwise the seal starts at 0, never matches the real
-- (nonzero) state, and the very first check hard-crashes on every run.
_flow_commit()
pull()
local root={
parent=nil,
has={},
map={},
va=P(...),
va_flag=true
}
local ast=parse_block({@@EOF@@},1)
if sem~=@@EOF@@ then B("tail") end
_vxc_parsing=false
if type(ast)~="table" or ast.k~=101 or type(ast.s)~="table" then B("ast-root") end
check()
-- Re-commit: check() above can itself silently poison K/CH on a genuine
-- mismatch, and eval_block()'s first call is periodic_recheck(), which
-- would otherwise compare against the now-stale pre-check() seal.
_state_commit()
@@V2POST@@
local sig=eval_block(ast,root)
-- One-shot payload: destroy instruction/string tables after the run so a
-- second-pass dump (or post-run inspection) cannot re-read tokens/literals.
_wipe()
if type(sig)=="table" and sig[1]==SRT then return U(sig[2]) end
end
`;

  const body = fill(template, {
    PAYLOAD: payloadLua,
    PROLOGUE: completePrologueLua,
    AUTHBLOCK: onlineAuth
      ? fill(authBlock, {
          AUTHURL: luaQuote(onlineAuth.url),
          AUTHTICKET: luaQuote(onlineAuth.ticket)
        })
      : "",
    EPREFIX: errorPrefix,
    AUTHGATE: authGateLua,
    RUNGUARD: runGuardLua,
    MEMREFS: memoryRefsLua,
    MODULECHECK: modularRuntimeLua,
    VMGUARD: vmGuardLua,
    V2BLOCK: v2RuntimeLua,
    V2C_CHECK: v2CombinedCheckLua,
    V2C_PERIODIC: v2CombinedPeriodicLua,
    V2POST: offlineV2 ? "if not _vxc_v2c_check() then return end" : "",
    RECHECK: recheckLua,
    MAKEHB: makeHeartbeatLua,
    ARGNONE: ARG_NONE,
    MAXDEPTH: MAX_DEPTH,
    AUTHURL: luaQuote(onlineAuth?.url || ""),
    AUTHTICKET: luaQuote(onlineAuth?.ticket || ""),
    ...ID
  });

  // Seal the entrypoint: VM locals live only inside vx_run. Replacing the
  // trailing call cannot reach read_tok/check/G/W/C — those upvalues are internal.
  // Factory mode returns a thin wrapper; non-factory self-invokes once.
  let output = factory
    ? `${body}\nreturn (function()\nlocal _run=vx_run\nvx_run=nil\nreturn function(vxe,...)\nif vxe~=nil then E=vxe end\nreturn _run(...)\nend\nend)()\n`
    : `${body}\nreturn (function(...)\nlocal _run=vx_run\nvx_run=nil\nreturn _run(...)\nend)(...)\n`;

  if (protectedMode) {
    const rename = (config.randomizeNames || config.antiDecompile || config.concealProtection)
      ? buildRenameMap(output, program.salt)
      : null;
    output = transformLua(output, { rename, stripComments: true });
  }

  // All generated exports are compacted after every transform. The scanner
  // preserves quoted strings and converts long-bracket strings safely.
  output = minifyGeneratedLuau(output);
  if (/[\r\n]/.test(output)) {
    throw new Error("Generated Luau output is not single-line.");
  }
  return output;
}

function hashText(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function validateOnlineAuth(value) {
  if (value === undefined || value === null) return null;
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("Invalid online authorization configuration.");
  }
  if (typeof value.url !== "string" || typeof value.ticket !== "string") {
    throw new TypeError("Online authorization requires a URL and signed ticket.");
  }
  let url;
  try { url = new URL(value.url); } catch { throw new TypeError("Invalid authorization URL."); }
  if (url.protocol !== "https:" && url.hostname !== "localhost") {
    throw new TypeError("Authorization URL must use HTTPS.");
  }
  if (value.ticket.length > 4096 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value.ticket)) {
    throw new TypeError("Invalid signed authorization ticket.");
  }
  return { url: url.toString(), ticket: value.ticket };
}

function luaQuote(value) {
  if (typeof value !== "string" || value.length > 4096) {
    throw new TypeError("Invalid online authorization value.");
  }
  return "\"" + value.replace(/\\/g, "\\\\").replace(/\"/g, "\\\"").replace(/\r/g, "\\r").replace(/\n/g, "\\n") + "\"";
}

export function protectWords(source, options = {}) {
  if (typeof source !== "string") {
    throw new TypeError("Source must be a string.");
  }
  if (!source.trim()) {
    throw new Error("Empty Luau source.");
  }
  if (source.includes("\0")) {
    throw new Error("Source contains invalid null character.");
  }
  if (Buffer.byteLength(source, "utf8") > MAX_SOURCE_SIZE) {
    throw new Error("Source code too large.");
  }
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("Invalid options object.");
  }

  const onlineAuth = validateOnlineAuth(options.onlineAuth);
  const shieldConfig = normalizeProtection(options.protection);
  const offlineV2 = normalizeOfflineV2(options.v2);
  if (offlineV2 && onlineAuth) {
    throw new TypeError("VXC Protection V2 is offline and cannot use onlineAuth.");
  }

  // protect → encode: inject source-level protection preamble *before*
  // tokenization so locks / watermark binding become part of the VM program
  // (they are decoded and executed by the word-instruction VM, not as an
  // outer wrapper applied after decode).
  let protectedSource = source;
  if (shieldConfig.enabled) {
    protectedSource = injectSourceProtectionPreamble(source, shieldConfig);
  }
  const compileSource = shieldConfig.enabled && shieldConfig.deadCode
    ? `${generateDeadCode(2 + randomInt(0, 4))}\n${protectedSource}`
    : protectedSource;
  const tokens = tokenize(compileSource);
  const significant = tokens.filter((token) => token.type !== "eof");
  if (significant.length > MAX_TOKENS) {
    throw new Error("Source contains too many tokens.");
  }

  validate(tokens);

  const canonical = significant
    .map((token) => `${token.type}:${token.value}`)
    .join("\u001f");
  const sourceIntegrity = hashText(canonical);

  let seed;
  if (Number.isInteger(options.seed)) {
    seed = options.seed >>> 0;
  } else if (shieldConfig.enabled && shieldConfig.watermark) {
    seed =
      (parseInt(
        createHash("sha256")
          .update(`${shieldConfig.watermark}|${sourceIntegrity}`, "utf8")
          .digest("hex")
          .slice(0, 8),
        16
      ) %
        2147483645) +
      1;
  } else {
    seed = randomInt(1, 2147483646);
  }

  const program = buildProgram(tokens, seed || 1);

  let shield = null;
  if (shieldConfig.enabled) {
    const payload = shieldConfig.encryptTables
      ? buildShieldPayload(program, shieldConfig, { sourceIntegrity })
      : { key: 0, alphabet: "", blob: "", tag: "" };
    shield = { config: shieldConfig, payload };
  }

  const luau = emitLuau(
    program,
    options.factory === true,
    onlineAuth,
    shield,
    offlineV2
  );

  const shieldLayers = [];
  if (shieldConfig.enabled) {
    // New flow marker: protection participates in the decode VM session.
    shieldLayers.push("protect-encode-decode-flow", "protection-inside-vx-run");
    shieldLayers.push(
      "modular-payload-validation",
      "modular-instruction-validation",
      "modular-opcode-validation",
      "modular-runtime-validation",
      "modular-entry-and-periodic-coordination",
      "integrity-v10.3-multi-round-mac",
      "integrity-cross-layer-fingerprint",
      "integrity-strengthened-word-cell-block-seals",
      "integrity-dual-chain",
      "integrity-payload-table-tag",
      "integrity-decode-gate",
      "integrity-min-check-before-parse"
    );
    if (
      shieldConfig.requireGame ||
      (shieldConfig.lockPlace && shieldConfig.lockPlace.length > 0) ||
      (shieldConfig.lockUser && shieldConfig.lockUser.length > 0) ||
      shieldConfig.watermark
    ) {
      shieldLayers.push("source-level-protection-preamble-in-vm");
    }
    if (shieldConfig.encryptTables) {
      shieldLayers.push("encrypted-payload-blob", "per-build-build-key");
    }
    if (shieldConfig.antiDump) {
      shieldLayers.push("one-shot-vm-payload-cleanup");
      if (shieldConfig.encryptTables) {
        shieldLayers.push("transient-decoder-buffer-cleanup");
      }
    }
    if (shieldConfig.antiDecompile) {
      shieldLayers.push("per-build-runtime-symbol-renaming", "tokenized-word-instruction-vm");
    }
    if (shieldConfig.trapProtection) {
      shieldLayers.push("vxc-trap-static-canary", "vxc-trap-function-reference", "vxc-trap-periodic-integrity");
    }
    if (shieldConfig.executorCheck) {
      shieldLayers.push("executor-runtime-compatibility-check");
    }
    if (shieldConfig.antiHook) {
      shieldLayers.push("runtime-builtin-attestation", "runtime-semantic-canary");
    }
    if (shieldConfig.antiDebug) {
      shieldLayers.push(
        "anti-debug-hook-detection",
        "timing-check",
        "nan-check",
        "guid-randomness-check",
        "anti-env-log"
      );
    }
    if (shieldConfig.antiTamperV2) {
      shieldLayers.push(
        "anti-tamper-v2-env-fingerprint",
        "anti-tamper-v2-anti-dumper",
        "anti-tamper-v2-advanced-antihook",
        "anti-tamper-v2-task-integrity",
        "anti-tamper-v2-signal-bindable",
        "anti-tamper-v2-drawing-probe"
      );
    }
    shieldLayers.push(
      "vm-word-instruction-encoding",
      "payload-lifetime-cleanup",
      "corrupt-reference-binding"
    );
    if (shieldConfig.poisonOnTamper) {
      shieldLayers.push("poisoned-state");
    }
    if (shieldConfig.autoKick) {
      shieldLayers.push("auto-kick-on-tamper");
    }
    if (shieldConfig.randomizeNames) {
      shieldLayers.push("runtime-identifier-randomization");
    }
    if (shieldConfig.concealProtection) {
      shieldLayers.push("protection-module-identifier-concealment");
    }
    if (shieldConfig.requireGame) {
      shieldLayers.push("game-required");
    }
    if (shieldConfig.lockPlace.length > 0) {
      shieldLayers.push("place-lock");
    }
    if (shieldConfig.lockUser.length > 0) {
      shieldLayers.push("user-lock");
    }
    if (shieldConfig.watermark) {
      shieldLayers.push("watermark-binding");
    }
  }

  return {
    format: "VXC-WORD-INSN-1",
    version: "10.0.0",
    extension: ".luau",
    protection:
      "VXC-V10-PROTECT-ENCODE-DECODE+WORD-INSN-CHAIN" +
      (shieldConfig.enabled ? "+SHIELD-IN-VM" : "") +
      (offlineV2 ? "+VXC-PROTECTION-V2-OFFLINE" : ""),
    authorization: onlineAuth ? { mode: "online-required", endpoint: onlineAuth.url } : { mode: "offline" },
    guardLayers: [
      "instruction-mac",
      "instruction-secondary-seal",
      "payload-cell-seal",
      "opcode-map-integrity",
      "manifest-cardinality",
      "dense-array-validation",
      "pre-parse-validation",
      "instruction-chain-digest",
      ...(onlineAuth ? ["server-signed-short-lived-ticket", "runtime-online-authorization"] : []),
      ...(offlineV2 ? getOfflineV2Layers() : []),
      ...shieldLayers
    ],
    transforms: {
      commentStripping: true,
      whitespaceCompaction: true,
      stringPreservation: true,
      tokenIntegrityCheck: true,
      identifierRenaming: false,
      perWordInstruction: true,
      wholeScriptBlob: false,
      keywordPlaintext: false,
      literalSealing: true,
      instructionMac: true,
      secondaryInstructionSeal: true,
      payloadCellSeal: true,
      opcodeMapIntegrity: true,
      manifestValidation: true,
      instructionChainDigest: true,
      loadstring: false,
      onlineAuthorization: Boolean(onlineAuth),
      serverSignedTicket: Boolean(onlineAuth),
      offlineProtectionV2: Boolean(offlineV2),
      encryptedPayload: Boolean(shieldConfig.enabled && shieldConfig.encryptTables),
      antiDump: Boolean(shieldConfig.enabled && shieldConfig.antiDump),
      antiDecompile: Boolean(shieldConfig.enabled && shieldConfig.antiDecompile),
      trapProtection: Boolean(shieldConfig.enabled && shieldConfig.trapProtection),
      executorCheck: Boolean(shieldConfig.enabled && shieldConfig.executorCheck),
      modularProtection: Boolean(shieldConfig.enabled),
      runtimeAttestation: Boolean(shieldConfig.enabled && shieldConfig.antiHook),
      antiDebug: Boolean(shieldConfig.enabled && shieldConfig.antiDebug),
      antiTamperV2: Boolean(shieldConfig.enabled && shieldConfig.antiTamperV2),
      poisonOnTamper: Boolean(shieldConfig.enabled && shieldConfig.poisonOnTamper),
      autoKick: Boolean(shieldConfig.enabled && shieldConfig.autoKick),
      placeLock: Boolean(shieldConfig.enabled && shieldConfig.lockPlace.length > 0),
      userLock: Boolean(shieldConfig.enabled && shieldConfig.lockUser.length > 0),
      randomizedRuntimeNames: Boolean(shieldConfig.enabled && shieldConfig.randomizeNames),
      protectionConcealment: Boolean(shieldConfig.enabled && shieldConfig.concealProtection),
      watermark: Boolean(shieldConfig.enabled && shieldConfig.watermark)
    },
    v2: { enabled: Boolean(offlineV2), version: offlineV2 ? "2.0.0" : null, mode: offlineV2 ? "offline" : null, layers: offlineV2 ? getOfflineV2Layers() : [] },
    shield: {
      enabled: Boolean(shieldConfig.enabled),
      version: SHIELD_VERSION,
      preset: shieldConfig.enabled ? shieldConfig.preset : null,
      layers: shieldLayers,
      watermarkTag:
        shieldConfig.enabled && shieldConfig.watermark
          ? computeWatermarkTag(shieldConfig.watermark)
          : null
    },
    tokenCount: significant.length,
    instructionCount: program.words.length,
    cellCount: program.cells.length,
    originalBytes: Buffer.byteLength(source, "utf8"),
    outputBytes: Buffer.byteLength(luau, "utf8"),
    sourceIntegrity,
    outputIntegrity: hashText(program.words.join(",")),
    source: luau
  };
}

export function exportLuau(source, options = {}) {
  return protectWords(source, options);
}
