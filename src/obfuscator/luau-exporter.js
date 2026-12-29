import { createHash, randomInt } from "node:crypto";

import {
  SHIELD_VERSION,
  buildPayloadLua,
  buildPrologueLua,
  buildRenameMap,
  buildShieldPayload,
  buildTrapProtectionLua,
  getTrapProtectionNames,
  computeWatermarkTag,
  normalizeProtection,
  transformLua
} from "./protection-layer.js";
import {
  buildOfflineV2RuntimeLua,
  getOfflineV2Layers,
  normalizeOfflineV2
} from "../security/stage2/offline-runtime-v2.js";

/**
 * VXC-WORD-INSN-9
 * Drop-in replacement for src/obfuscator/luau-exporter.js
 *
 * Every significant Luau word becomes its own instruction.
 * Keywords and operators are opcodes (no plaintext).
 * Identifiers, numbers, and strings are sealed per occurrence.
 * The emitted program is a VM: it never stores the original
 * script as one source blob and it never loadstring()s it.
 */

const MAX_SOURCE_SIZE = 100_000;
const MAX_TOKENS = 50_000;
const ARG_NONE = 262143;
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

function macOf(pop, arg, index, salt) {
  let x = (salt + index * 131 + pop * 17 + arg * 3) % 32768;
  x = (x * 33 + 7) % 32768;
  return x;
}

function packWord(pop, arg, index, salt) {
  const mac = macOf(pop, arg, index, salt);
  return pop * 8589934592 + arg * 32768 + mac;
}

// Independent secondary integrity lanes. These are tamper-evident checks,
// not signatures: all client-side verification material is necessarily visible.
function wordSeal(pop, arg, index, salt) {
  let x = (salt + index * 65599 + pop * 257 + arg * 17) % 4294967296;
  x = (x * 33 + 17) % 4294967296;
  x = (x * 33 + index + 29) % 4294967296;
  return x;
}

function cellSeal(bytes, index, salt) {
  let x = (salt + index * 97 + 0x51ed) % 4294967296;
  for (let j = 0; j < bytes.length; j++) {
    x = (x * 33 + bytes[j] + (j + 1) * 17) % 4294967296;
  }
  return x;
}

// Group the per-cell seals into independently checked blocks. This adds a
// second integrity lane without changing the VM instruction or payload format.
function blockSeal(cellChecks, blockIndex, salt, blockSize = 16) {
  const start = blockIndex * blockSize;
  const end = Math.min(start + blockSize, cellChecks.length);
  let x = (salt + (blockIndex + 1) * 193 + 0x71a92) % 4294967296;
  for (let i = start; i < end; i++) {
    x = (x * 33 + cellChecks[i] * 17 + (i + 1) * 31) % 4294967296;
  }
  return x;
}

function mapSeal(map) {
  let x = 0;
  for (const key of Object.keys(map).map(Number).sort((a, b) => a - b)) {
    x = (x + (key * 31 + map[key] * 17)) % 4294967296;
  }
  return x;
}

// Whole-stream chain digest. Unlike the per-word mac/seal (which only see
// their own index, pop and arg), every step here folds the PREVIOUS step's
// output back in. Patching, deleting or splicing any single instruction -
// even one that keeps a perfectly valid per-word mac/seal for its slot -
// changes the running value for every instruction after it, so the whole
// chain has to be rebuilt by hand instead of just one word's checks.
function chainSeed(salt) {
  return (salt * 7 + 0x2f1b) % 4294967296;
}

function chainStep(chain, pop, arg, index, salt) {
  let x = (chain + salt + index * 193 + pop * 131 + arg * 71 + 11) % 4294967296;
  x = (x * 33 + 101) % 4294967296;
  x = (x * 33 + pop + 7) % 4294967296;
  x = (x * 33 + arg + 13) % 4294967296;
  return x;
}

function sealBytes(bytes, index, salt) {
  let key = u32(salt * index + 2654435769);
  const out = [];
  for (let j = 0; j < bytes.length; j++) {
    key = u32(key * 1664525 + 1013904223 + j);
    out.push(bytes[j] ^ (key % 256));
  }
  return out;
}

function seal(text, index, salt) {
  return sealBytes(Buffer.from(text, "utf8"), index, salt);
}

/** Split payload into 2–6 random chunks so no full string sits in one cell. */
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
      sz = 1 + (rng() % maxSz);
    }
    chunks.push(Buffer.from(bytes.subarray(i, i + sz)));
    i += sz;
  }
  if (chunks.length === 1 && bytes.length > 2) {
    const mid = 1 + (rng() % (bytes.length - 1));
    return [Buffer.from(bytes.subarray(0, mid)), Buffer.from(bytes.subarray(mid))];
  }
  // Cap extreme fragmentation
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

/** Recipe: [min_pc:u16 LE][n:u8][idx1:u16 LE]...[idxN:u16 LE] */
function encodeRecipe(minPc, cellIndices) {
  const buf = Buffer.alloc(2 + 1 + cellIndices.length * 2);
  buf.writeUInt16LE(Math.min(minPc, 65535) >>> 0, 0);
  buf[2] = cellIndices.length & 0xff;
  for (let i = 0; i < cellIndices.length; i++) {
    buf.writeUInt16LE(cellIndices[i] & 0xffff, 3 + i * 2);
  }
  return buf;
}

function makeRng(seed) {
  // xorshift32 — stronger than classic LCG; still deterministic for build reproducibility.
  let state = seed >>> 0;
  if (state === 0) state = 0x9e3779b9;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
}

function buildProgram(tokens, seed) {
  const rng = makeRng(seed);
  const salt = (rng() % 2147483646) + 1;
  const words = [];
  const cells = [];
  const significant = tokens.filter((token) => token.type !== "eof");

  // Collect payloads with fragmentation + recipes. Cell table is shuffled later.
  const pending = []; // { semantic, recipeMinPc, chunks: Buffer[], isPlain: bool }
  for (let index = 0; index < significant.length; index++) {
    const token = significant[index];
    const semantic = tokenSemantic(token);
    if (semantic === undefined) {
      throw new SyntaxError(`Unknown token '${token.value}'`);
    }
    const payload = tokenPayload(token);
    if (payload !== null) {
      const chunks = splitPayload(payload, rng);
      pending.push({ semantic, recipeMinPc: index, chunks });
    } else {
      pending.push({ semantic, recipeMinPc: 0, chunks: null });
    }
  }

  // Allocate fragment cells first (placeholders), then recipe cells, then shuffle.
  const fragmentEntries = []; // { bytes, owner }
  const recipePlans = []; // { minPc, fragmentLocalIds: number[], wordIndex }
  for (let wi = 0; wi < pending.length; wi++) {
    const item = pending[wi];
    if (!item.chunks) {
      words.push(null);
      words[wi] = { semantic: item.semantic, arg: ARG_NONE };
      continue;
    }
    const fragIds = [];
    for (const chunk of item.chunks) {
      fragIds.push(fragmentEntries.length);
      fragmentEntries.push({ bytes: chunk });
    }
    recipePlans.push({ minPc: item.recipeMinPc, fragIds, wordIndex: wi });
    words.push(null);
    words[wi] = { semantic: item.semantic, arg: -1 }; // filled after shuffle
  }

  // Build raw cell list: fragments then recipes (pre-shuffle order)
  const rawCells = []; // { kind: 'frag'|'recipe', bytes: Buffer, plan?: ... }
  for (const fr of fragmentEntries) {
    rawCells.push({ kind: "frag", bytes: fr.bytes });
  }
  const recipeCellLocal = []; // index into rawCells for each recipePlan
  for (const plan of recipePlans) {
    recipeCellLocal.push(rawCells.length);
    // placeholder bytes; real recipe rewritten after shuffle remap
    rawCells.push({ kind: "recipe", bytes: Buffer.alloc(3), plan });
  }

  // Fisher–Yates shuffle cell order
  const order = Array.from({ length: rawCells.length }, (_, i) => i);
  for (let i = order.length - 1; i > 0; i--) {
    const j = rng() % (i + 1);
    [order[i], order[j]] = [order[j], order[i]];
  }
  const oldToNew = new Array(rawCells.length);
  order.forEach((oldIdx, newIdx) => {
    oldToNew[oldIdx] = newIdx + 1; // 1-based cell indices
  });

  // Materialize sealed cells in shuffled order
  for (let newIdx = 0; newIdx < order.length; newIdx++) {
    const oldIdx = order[newIdx];
    const entry = rawCells[oldIdx];
    const cellIndex = newIdx + 1;
    if (entry.kind === "frag") {
      cells.push(sealBytes(entry.bytes, cellIndex, salt));
    } else {
      // remap fragment ids to shuffled 1-based indices
      const plan = entry.plan;
      const mapped = plan.fragIds.map((fid) => oldToNew[fid]);
      const recipeBuf = encodeRecipe(plan.minPc, mapped);
      cells.push(sealBytes(recipeBuf, cellIndex, salt));
      words[plan.wordIndex].arg = cellIndex; // point word at recipe cell
    }
  }

  // Sanity: every non-NONE arg must be set
  for (let wi = 0; wi < words.length; wi++) {
    if (words[wi].arg === -1) {
      throw new Error("Recipe arg was not assigned after shuffle");
    }
  }

  const pops = [];
  const used = new Set();
  while (pops.length < 63) {
    const pop = (rng() % 4000) + 1;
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
  const packed = words.map((word, index) => {
    const pop = popBySemantic.get(word.semantic);
    chain = chainStep(chain, pop, word.arg, index, salt);
    return packWord(pop, word.arg, index, salt);
  });
  const chainCheck = chain;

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

  return {
    salt, header, cells, words: packed, map,
    wordChecks, cellChecks, opcodeCheck, chainCheck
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
MH=${program.opcodeCheck}
CH=${program.chainCheck}
NONE=${ARG_NONE}`;
  }

  const blockSize = 16;
  const blockChecks = Array.from(
    { length: Math.ceil(program.cellChecks.length / blockSize) },
    (_, index) => blockSeal(program.cellChecks, index, program.salt, blockSize)
  );
  payloadLua = `${payloadLua}\nQ={${blockChecks.join(",")}}\nQB=${blockSize}\nT={}`;

  const errorPrefix = protectedMode
    ? `p${(program.salt % 0xfff).toString(16)}:`
    : "vxc:";

  const prologueLua = protectedMode
    ? buildPrologueLua(config, errorPrefix)
    : `local _vxc_mark,_vxc_maybeFail,_vxc_forceKick,_vxc_soft
local _vxc_guard,_vxc_timing,_vxc_nancheck,_vxc_guidcheck,_vxc_envlog,_vxc_envscan,_vxc_lock
local _vxc_corrupt`;

  const executorCompatibilityLua = protectedMode && config.executorCheck
    ? `local function _vxc_executor_check()
-- Check required language primitives only; optional executor APIs are not requirements.
if type(type)~="function" or type(pcall)~="function" or
type(pairs)~="function" or type(ipairs)~="function" or
type(error)~="function" or type(tostring)~="function" or
type(table)~="table" or type(string)~="table" or type(math)~="table" then
error("${errorPrefix}unsupported runtime environment",0)
end
if type(table.concat)~="function" or type(string.byte)~="function" or
type(string.char)~="function" or type(math.floor)~="function" then
error("${errorPrefix}unsupported runtime environment",0)
end
return true
end`
    : "";
  const trapProtectionLua = protectedMode && config.trapProtection
    ? buildTrapProtectionLua(program.salt)
    : "";
  const completePrologueLua = [prologueLua, executorCompatibilityLua, trapProtectionLua]
    .filter(Boolean).join("\n");

  const authGateLua = onlineAuth ? "vxc_online_authorize()" : "";
  const v2RuntimeLua = offlineV2 ? buildOfflineV2RuntimeLua() : "";
  const v2CombinedCheckLua = offlineV2
    ? `local function _vxc_v2c_check()
  local coreOk=check()
  if _vxc_v2_failed or not coreOk then _vxc_v2_failed=true return false end
  local v2Ok=_vxc_v2_check()
  if _vxc_v2_failed or not v2Ok then _vxc_v2_failed=true return false end
  return true
end`
    : "";
  const v2CombinedPeriodicLua = offlineV2
    ? "if not _vxc_v2c_check() then _vxc_v2_failed=true return end"
    : "check()";

  const guardCalls = [];
  if (protectedMode) {
    // A soft guard may return instead of throwing. Stop before the core check
    // or parser can continue with payload tables already marked as corrupt.
    guardCalls.push("if not _vxc_modules_check() then _vxc_v2_failed=true return end");
    if (config.executorCheck) guardCalls.push(`if not _vxc_executor_check or not _vxc_executor_check() then error("${errorPrefix}unsupported runtime environment",0) end`);
    if (config.antiHook) guardCalls.push("if _vxc_guard then _vxc_guard() end");
    if (config.antiDebug) {
      // Full env suite at run entry: debug + timing + NaN + GUID + env-log
      guardCalls.push("if _vxc_envscan then _vxc_envscan() end");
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
    const trapCheckName = getTrapProtectionNames(program.salt).check;
    guardCalls.push(`if not ${trapCheckName} or not ${trapCheckName}() then if _vxc_mark then _vxc_mark(91) end error("${errorPrefix}trap integrity validation failed",0) end`);
  }
  const runGuardLua = guardCalls.join("\n");

  const recheckParts = [];
  if (protectedMode) {
    // Module validation scans the opcode map; avoid repeating it every few dozen AST blocks.
    recheckParts.push("if vcount%((SK%97)+257)==0 and not _vxc_modules_check() then _vxc_v2_failed=true return end");
  }
  if (protectedMode && config.antiHook) {
    recheckParts.push("if vcount%((SK%67)+97)==0 and _vxc_guard then _vxc_guard() end");
  }
  if (protectedMode && config.antiDebug) {
    // Stagger heavy checks so they don't all run on the same tick.
    // The timing probe performs a 25,000-iteration loop; run it much less often.
    recheckParts.push("if vcount%((SK%501)+900)==0 and _vxc_timing then _vxc_timing() end");
    recheckParts.push("if vcount%((SK%127)+257)==0 and _vxc_nancheck then _vxc_nancheck() end");
    recheckParts.push("if vcount%((SK%217)+503)==0 and _vxc_guidcheck then _vxc_guidcheck() end");
    recheckParts.push("if vcount%((SK%297)+701)==0 and _vxc_envlog then _vxc_envlog() end");
  }
  if (protectedMode && config.autoKick) {
    recheckParts.push("if _vxc_maybeFail then _vxc_maybeFail() end");
  }
  if (protectedMode && config.trapProtection) {
    const trapCheckName = getTrapProtectionNames(program.salt).check;
    recheckParts.push(`if vcount%((SK%137)+307)==0 and not ${trapCheckName}() then if _vxc_mark then _vxc_mark(92) end error("${errorPrefix}trap integrity validation failed",0) end`);
  }
  const recheckLua = recheckParts.join("\n");

  const makeHeartbeatLua = protectedMode ? "heartbeat()" : "";
  const modularRuntimeLua = protectedMode ? `local function _vxc_modules_check()
local function _fail(reason)
B(reason)
return false
end
local function _payload()
if type(C)~="table" or type(D)~="table" or type(Q)~="table" then return _fail("module:payload") end
return true
end
local function _instructions()
if type(W)~="table" or type(R)~="table" or #W~=#R then return _fail("module:instructions") end
return true
end
local function _opcodes()
if type(M)~="table" then return _fail("module:opcodes") end
local n=0
for k,v in pairs(M) do
if type(k)~="number" or type(v)~="number" or v<1 or v>63 then return _fail("module:opcodes") end
n=n+1
end
if n<=0 then return _fail("module:opcodes") end
return true
end
local function _runtime()
if type(T)~="table" or type(QB)~="number" or QB<1 then return _fail("module:runtime") end
return true
end
if not _payload() then return false end
if not _instructions() then return false end
if not _opcodes() then return false end
if not _runtime() then return false end
return true
end
` : "";

  const authBlock = onlineAuth
    ? `local VXC_AUTH_URL=@@AUTHURL@@
local VXC_AUTH_TICKET=@@AUTHTICKET@@
local function vxc_online_authorize()
  if type(VXC_AUTH_URL)~="string" or VXC_AUTH_URL=="" or type(VXC_AUTH_TICKET)~="string" or VXC_AUTH_TICKET=="" then error("${errorPrefix}online authorization configuration missing",0) end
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
  if not ok or result~=true then error("${errorPrefix}online authorization failed: "..tostring(result),0) end
  return true
end
`
    : "";

  const template = `-- VXC-V10-DUAL-LAYER-ONLINE | VXC-WORD-INSN-10
@@PROLOGUE@@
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
local _vxc_v2_failed=false
@@V2BLOCK@@
local Z,H,C,W,M,R,D,T,MH,CH,NONE,Q,QB
local pc=1
local K=0
local SK=0
-- Session gate: decoder/payload only live while vx_run is active.
local _armed=false
local _tok_n=0
local _check_n=0
local _state_stamp=0
local function _wipe()
if type(W)=="table" then for i=1,#W do W[i]=0 end end
if type(C)=="table" then for i=1,#C do C[i]={0} end end
if type(R)=="table" then for i=1,#R do R[i]=0 end end
if type(D)=="table" then for i=1,#D do D[i]=0 end end
if type(T)=="table" then for k in pairs(T) do T[k]=nil end end
if type(M)=="table" then for k in pairs(M) do M[k]=nil end end
Z,H,MH,CH,SK=0,0,0,0,0
K=0
pc=1
_armed=false
_tok_n=0
_check_n=0
_state_stamp=0
end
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
if _vxc_at_bind then _vxc_at_bind() end
-- Parser errors must always stop parsing. Soft-fail is only valid after a
-- complete AST exists; otherwise parse_atom/parse_stat can return nil and
-- later code crashes while indexing node.k.
local _vxc_parsing=false
local function B(m)
if not _vxc_parsing and _vxc_soft and _vxc_mark then
local code=type(m)=="number" and m or (type(m)=="string" and #m or 1)
_vxc_v2_failed=true
_vxc_mark(code)
_corrupt()
if _vxc_maybeFail then _vxc_maybeFail() end
return
end
error("@@EPREFIX@@"..tostring(m),0)
end
local function u32(n)
return n%4294967296
end
-- Compact keyed 32-bit ARX-style mixer. This is an integrity checksum,
-- not a cryptographic substitute for a server-held MAC key.
local function keyedSeed(key,salt)
return u32(key*65599+salt*257+0x2f1b)
end
local function keyedStep(chain,key,pop,arg,index)
local x=u32(chain+key*65599+index*257+pop*131+arg*17)
x=u32(x*65599+key+pop*97+11)
x=u32(x*257+arg+index*17+29)
return x
end
-- Runtime state seal covers the VM cursor and execution-chain state. It is
-- refreshed only at legitimate parser transitions, then checked at read and
-- periodic execution boundaries. This is consistency validation, not a secret
-- cryptographic MAC against an attacker who can rewrite the generated code.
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
local _bitlib=type(bit32)=="table" and bit32 or nil
local function _bitop(a,b,mode)
a=u32(a); b=u32(b)
local fn=_bitlib and (mode==1 and _bitlib.band or mode==2 and _bitlib.bor or _bitlib.bxor)
if type(fn)=="function" then
local ok,v=pcall(fn,a,b)
if ok and type(v)=="number" then return u32(v) end
end
local r,bit=0,1
for _=1,32 do
local aa,bb=a%2,b%2
local hit=(mode==1 and aa==1 and bb==1) or (mode==2 and (aa==1 or bb==1)) or (mode==3 and aa~=bb)
if hit then r=r+bit end
a=(a-aa)/2
b=(b-bb)/2
bit=bit*2
end
return u32(r)
end
local function _bit_and(a,b) return _bitop(a,b,1) end
local function _bit_or(a,b) return _bitop(a,b,2) end
local function bxor(a,b) return _bitop(a,b,3) end
@@PAYLOAD@@
K=(Z*7+0x2f1b)%4294967296
-- No plaintext cache: each decode is ephemeral (P2: remove string table dump surface).
-- Decrypt one sealed cell (static keystream + SK keystream).
local function _dec_cell(i)
local raw=C[i]
if raw==nil or type(raw)~="table" or T[i] then B("cell-state") return nil end
local key=u32(Z*i+2654435769)
local sk=u32(SK*65599+i*257)
local out={}
for j=1,#raw do
key=u32(key*1664525+1013904223+(j-1))
sk=u32(sk*1664525+1013904223+j)
out[j]=bxor(raw[j],bxor(key%256,sk%256))
end
for j=1,#raw do raw[j]=0 end
C[i]={}
T[i]=true
return out
end
-- G(i): recipe cell → progress gate → assemble fragments (lazy computed string).
local function G(i)
if not _armed then
_corrupt()
if _vxc_mark then _vxc_mark(41) end
return ""
end
local recipe=_dec_cell(i)
if recipe==nil or #recipe<3 then B("recipe") return "" end
local min_pc=recipe[1]+recipe[2]*256
local nchunks=recipe[3]
if nchunks<1 or nchunks>32 then B("recipe-n") return "" end
if #recipe<3+nchunks*2 then B("recipe-len") return "" end
-- Progress gate: cannot materialize string before its first-use instruction window.
if type(_tok_n)=="number" and _tok_n<min_pc then
B("progress-gate")
return ""
end
local parts={}
for c=1,nchunks do
local lo=recipe[3+(c-1)*2+1]
local hi=recipe[3+(c-1)*2+2]
local idx=lo+hi*256
local frag=_dec_cell(idx)
if frag==nil then B("frag") return "" end
local chars={}
for j=1,#frag do chars[j]=string.char(frag[j]) end
parts[c]=table.concat(chars)
for j=1,#frag do frag[j]=nil end
end
for j=1,#recipe do recipe[j]=nil end
return table.concat(parts)
end
-- VXC Runtime Memory Integrity V1.
-- Keep private references and expected dense-array sizes for core VM storage.
-- This detects accidental/replacement/shape corruption; it is not tamper-proof
-- against an attacker who can rewrite the generated runtime itself.
local _mem_refs={["C"]=C,["W"]=W,["R"]=R,["D"]=D,["Q"]=Q,["M"]=M}
local _mem_sizes={["C"]=#C,["W"]=#W,["R"]=#R,["D"]=#D,["Q"]=#Q}
-- Stage 8: snapshot the opcode map independently from its table reference.
-- The order-independent sum complements the existing uniqueness/range checks.
local function _mem_map_fingerprint(t)
local count,sum=0,0
for k,v in pairs(t) do
if type(k)~="number" or k%1~=0 or type(v)~="number" or v%1~=0 then
return -1,-1
end
count=count+1
sum=(sum+k*31+v*17)%4294967296
end
return count,sum
end
local _mem_map_count,_mem_map_sum=_mem_map_fingerprint(M)
-- M is a sparse opcode dictionary, so store its cardinality separately.
_mem_sizes["M"]=_mem_map_count
local function _mem_validate_table(t,expected)
if type(t)~="table" or type(expected)~="number" or expected<0 then
B("guard:memory-table")
return false
end
local count=0
for k in pairs(t) do
if type(k)~="number" or k%1~=0 or k<1 or k>expected then
B("guard:memory-index")
return false
end
count=count+1
end
if count~=expected then
B("guard:memory-cardinality")
return false
end
for i=1,expected do
if rawget(t,i)==nil then
B("guard:memory-hole")
return false
end
end
return true
end
-- VXC MULTI-LAYER INTEGRITY RUNTIME 10.1
-- Independent instruction, payload, and opcode-map validation lanes.
-- IMPORTANT: never decrypt cells here (no G()). Raw digest only — otherwise
-- check() becomes a free plaintext dump oracle for every sealed string.
local function check()
_check_n=_check_n+1
if not _armed then
-- Unarmed integrity probe = dump tooling. Poison + wipe, do not report clean OK.
if _vxc_mark then _vxc_mark(42) end
_wipe()
B("guard:session")
return
end
local n=#W
local x=(Z+n*3)%32768
x=(x*33+7)%32768
if x~=H then B("guard:header") end
if n<=0 or n>50000 then B("guard:word-count") end
if type(C)~="table" or type(W)~="table" or type(M)~="table" or type(R)~="table" or type(D)~="table" or type(T)~="table" or type(Q)~="table" or QB~=16 then B("guard:tables") end
-- Verify identity and exact dense cardinality, not only Lua's undefined-on-holes #.
if C~=_mem_refs["C"] or W~=_mem_refs["W"] or R~=_mem_refs["R"] or D~=_mem_refs["D"] or Q~=_mem_refs["Q"] or M~=_mem_refs["M"] then B("guard:memory-reference") end
_mem_validate_table(W,_mem_sizes["W"])
_mem_validate_table(C,_mem_sizes["C"])
_mem_validate_table(R,_mem_sizes["R"])
_mem_validate_table(D,_mem_sizes["D"])
_mem_validate_table(Q,_mem_sizes["Q"])
if #W~=_mem_sizes["W"] or #C~=_mem_sizes["C"] or #R~=_mem_sizes["R"] or #D~=_mem_sizes["D"] or #Q~=_mem_sizes["Q"] then B("guard:memory-size") end
if #R~=n or #D~=#C or #Q~=math.ceil(#D/QB) then B("guard:manifest-size") end
local mapCount,mapSeen,mapSum=0,{},0
for k,v in pairs(M) do
if type(k)~="number" or k%1~=0 or type(v)~="number" or v%1~=0 or v<1 or v>63 or mapSeen[v] then B("guard:map-entry") end
mapSeen[v]=true
mapCount=mapCount+1
mapSum=(mapSum+k*31+v*17)%4294967296
end
if mapCount~=_mem_sizes["M"] or mapSum~=MH then B("guard:map-integrity") end
-- Cross-layer opcode-map seal: compare live contents to the independent
-- generation-time snapshot as well as the legacy MH check.
if mapCount~=_mem_map_count or mapSum~=_mem_map_sum then B("guard:map-manifest") end
local chain=keyedSeed(SK,Z)
for i=1,n do
local w=W[i]
if type(w)~="number" or w<0 or w%1~=0 then B("guard:word-type") end
local mac=w%32768
local t=math.floor(w/32768)
local a=t%262144
local pop=math.floor(t/262144)
local semantic=M[pop]
if type(semantic)~="number" or semantic%1~=0 or semantic<1 or semantic>63 then B("guard:opcode") end
if a~=NONE and (a<1 or a>#C or a%1~=0) then B("guard:operand") end
local expected=(Z+(i-1)*131+pop*17+a*3)%32768
expected=(expected*33+7)%32768
if mac~=expected then B("guard:word-integrity") end
local secondary=(Z+(i-1)*65599+pop*257+a*17)%4294967296
secondary=(secondary*33+17)%4294967296
secondary=(secondary*33+(i-1)+29)%4294967296
-- Session-keyed seal: R was folded with SK at arm.
secondary=u32(secondary+SK*65599+i*257)
if R[i]~=secondary then B("guard:word-seal") end
chain=keyedStep(chain,SK,pop,a,i-1)
end
if chain~=CH then B("guard:chain") end
-- Seal verification only (raw bytes). Do NOT call G() — that would fill cache
-- with every plaintext literal and hand a dump script the full string table.
for i=1,#C do
local raw=C[i]
if type(raw)~="table" then B("guard:cell-shape") end
if T[i] then
if #raw~=0 then B("guard:cell-consumed") end
else
local digest=(Z+i*97+0x51ed)%4294967296
for j=1,#raw do
local b=raw[j]
if type(b)~="number" or b<0 or b>255 or b%1~=0 then B("guard:cell-byte") end
digest=(digest*33+b+j*17)%4294967296
end
digest=u32(digest+SK*97+i*51)
if D[i]~=digest then B("guard:cell-seal") end
end
end
-- Verify independent 16-cell blocks against the original per-cell seals.
-- D is session-folded at arm, so reverse that fold before hashing each block.
for block=1,#Q do
local first=(block-1)*QB+1
local last=math.min(first+QB-1,#D)
local digest=(Z+block*193+0x71a92)%4294967296
for i=first,last do
local base=u32(D[i]-SK*97-i*51)
digest=(digest*33+base*17+i*31)%4294967296
end
if Q[block]~=digest then B("guard:block-seal") end
end
for k,v in pairs(Q) do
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
@@V2C_CHECK@@
@@MODULECHECK@@
local function heartbeat()
if not _armed then return end
local n=#W
local x=(Z+n*3)%32768
x=(x*33+7)%32768
if x~=H then B("hb:header") end
-- Keyed chain: running K must match CH after session fold applied at arm.
if K~=CH then B("hb:chain") end
end
local vcount=0
-- Full integrity scans traverse the complete instruction and payload arrays.
-- Keep the scan cadence sparse; lightweight state/heartbeat checks remain per block.
local RECHECK_EVERY=(Z%121)+240
local function periodic_recheck()
_state_check()
if _vxc_v2_failed then return end
heartbeat()
if _vxc_v2_failed then return end
vcount=vcount+1
if vcount%RECHECK_EVERY==0 then
@@V2C_PERIODIC@@
-- Re-roll interval so guard cadence is not a stable signature.
RECHECK_EVERY=((RECHECK_EVERY*33+SK+vcount*7)%121)+240
end
@@RECHECK@@
if _vxc_v2_failed then return end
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
-- VXC Instruction Validation V3: validate the complete decoded word before
-- changing the VM cursor, execution chain, or consuming a payload cell.
local function _instruction_check(w,index)
if type(index)~="number" or index%1~=0 or index<1 or index>#W then B("guard:instruction-index") return nil,nil end
if type(w)~="number" or w~=w or w<0 or w%1~=0 then B("guard:instruction-word") return nil,nil end
local mac=w%32768
local t=(w-mac)/32768
local a=t%262144
local pop=(t-a)/262144
if pop%1~=0 or pop<1 or pop>4000 then B("guard:opcode-range") return nil,nil end
local semantic=M[pop]
if type(semantic)~="number" or semantic%1~=0 or semantic<1 or semantic>63 then B("guard:opcode-semantic") return nil,nil end
if a~=NONE and (a%1~=0 or a<1 or a>#C) then B("guard:operand-range") return nil,nil end
local expected=(Z+(index-1)*131+pop*17+a*3)%32768
expected=(expected*33+7)%32768
if mac~=expected then B("guard:instruction-mac") return nil,nil end
local secondary=(Z+(index-1)*65599+pop*257+a*17)%4294967296
secondary=(secondary*33+17)%4294967296
secondary=(secondary*33+(index-1)+29)%4294967296
secondary=u32(secondary+SK*65599+index*257)
if R[index]~=secondary then B("guard:instruction-seal") return nil,nil end
if a~=NONE and T[a] then B("guard:operand-consumed") return nil,nil end
return semantic,a,pop
end
read_tok=function()
if not _armed then
_corrupt()
if _vxc_mark then _vxc_mark(44) end
return @@EOF@@,NONE,nil
end
_state_check()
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
local s,a,pop=_instruction_check(w,pc)
if s==nil then return @@EOF@@,NONE,nil end
local idx=pc-1
K=keyedStep(K,SK,pop,a,idx)
pc=pc+1
_state_commit()
local text=nil
if a~=NONE then text=G(a) end
return s,a,text
end
-- VXC Control Flow Integrity V1: track parser block entry/exit and
-- token-cursor transitions. This validates parser consistency; it is not a
-- cryptographic barrier against an attacker who can rewrite the generated VM.
local _flow_stack,_flow_serial,_flow_stamp={},0,0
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
local SVXERR={}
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
local map={}
for k,v in pairs(scope.has) do
if v then
has[k]=true
-- Copy name-to-cell bindings, not values: shadowing stays distinct while
-- closures continue to share updates to the same lexical local.
map[k]=scope.map[k]
end
end
return {parent=capture(scope.parent),has=has,map=map}
end
local function lookup(scope,name)
local s=scope
while s do
if s.has[name] then
local cell=s.map[name]
return type(cell)=="table" and cell.value or nil
end
s=s.parent
end
return E[name]
end
local function assign_name(scope,name,value)
local s=scope
while s do
if s.has[name] then
local cell=s.map[name]
if type(cell)~="table" then cell={value=nil}; s.map[name]=cell end
cell.value=value
return
end
s=s.parent
end
E[name]=value
end
local function declare(scope,name,value)
scope.has[name]=true
scope.map[name]={value=value}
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
s.map[proto.p[i]]={value=args[i]}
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
if type(sig)=="table" and sig[1]==SVXERR then error(sig[2],0) end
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
local cell=scope.map[node.n]
if type(cell)=="table" then cell.value=fn else scope.map[node.n]={value=fn} end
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
if _vxc_v2_failed then return {SVXERR,"@@EPREFIX@@runtime integrity validation failed"} end
for i=1,#block.s do
if _vxc_v2_failed then return {SVXERR,"@@EPREFIX@@runtime integrity validation failed"} end
local sig=eval_stat(block.s[i],scope)
if _vxc_v2_failed then return {SVXERR,"@@EPREFIX@@runtime integrity validation failed"} end
if sig~=nil then return sig end
end
return nil
end
_armed=true
_tok_n=0
_check_n=0
pc=1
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
-- Session-fold cell bytes so offline static extraction cannot recover plaintext.
-- G() requires both the static keystream and SK keystream (see decode above).
for i=1,#C do
local raw=C[i]
if type(raw)=="table" then
local sk=u32(SK*65599+i*257)
for j=1,#raw do
sk=u32(sk*1664525+1013904223+j)
raw[j]=bxor(raw[j],sk%256)
end
end
end
-- Build the session-keyed whole-stream digest; K follows executed words.
CH=keyedSeed(SK,Z)
for i=1,#W do
local w=W[i]
local mac=w%32768
local t=math.floor(w/32768)
local a=t%262144
local pop=math.floor(t/262144)
CH=keyedStep(CH,SK,pop,a,i-1)
end
K=keyedSeed(SK,Z)
@@RUNGUARD@@
check()
if _vxc_v2_failed then return end
-- Commit the runtime-state seal only after every startup guard (RUNGUARD
-- and check()) has had a chance to run. Those guards may silently fold
-- tamper-poison into K/CH/Z (poisonOnTamper); committing before them meant
-- any such silent correction immediately contradicted the seal on the very
-- first read_tok() call and hard-crashed with "guard:runtime-state" even
-- though poisonOnTamper is supposed to degrade silently, not crash.
_state_commit()
loop_depth=0
vararg_ok=true
depth=0
-- The first token is prefetched before parse_block starts. Keep parser
-- failures hard during this read too; otherwise a soft-fail can leave
-- nsem=nil and the parser later reports the misleading stat@...:nil.
_vxc_parsing=true
nsem,narg,ntxt=read_tok()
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
@@POSTPARSECHECK@@
local sig=eval_block(ast,root)
if type(sig)=="table" and sig[1]==SVXERR then error(sig[2],0) end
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
    V2BLOCK: v2RuntimeLua,
    V2C_CHECK: v2CombinedCheckLua,
    V2C_PERIODIC: v2CombinedPeriodicLua,
    POSTPARSECHECK: offlineV2
      ? `if not _vxc_v2c_check() then error("${errorPrefix}offline-v2 integrity validation failed",0) end`
      : "check()",
    RECHECK: recheckLua,
    MAKEHB: makeHeartbeatLua,
    MODULECHECK: modularRuntimeLua,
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
    const rename = (config.randomizeNames || config.antiDecompile)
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

  // Compile startup diagnostics as ordinary source so their statements and
  // string constants enter the same token stream and VM payload as user code.
  // This keeps the diagnostics subject to the same obfuscation/protection path.
  const debugDiagnosticsSource = `local _vxc_debugTask=task
local _vxc_debugClock=os and os.clock
if type(_vxc_debugTask)=="table" and type(_vxc_debugTask.spawn)=="function" and type(_vxc_debugTask.wait)=="function" and type(_vxc_debugClock)=="function" then
local _vxc_debugRunning=true
local _vxc_debugCounter=0
local _vxc_debugStart=_vxc_debugClock()
_vxc_debugTask.spawn(function()
while _vxc_debugRunning and (_vxc_debugClock()-_vxc_debugStart)<3 do
_vxc_debugCounter=_vxc_debugCounter+1
print("[VXC DEBUG] Message #".._vxc_debugCounter)
warn("[VXC WARNING] Warning #".._vxc_debugCounter)
_vxc_debugTask.wait(0.01)
end
_vxc_debugRunning=false
end)
_vxc_debugTask.wait(0.8)
_vxc_debugRunning=false
end`;
  const compileSource = `${debugDiagnosticsSource}\n${source}`;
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
    if (shieldConfig.antiHook) {
      shieldLayers.push("runtime-builtin-attestation");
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
      "VXC-V10-DUAL-LAYER-ONLINE+WORD-INSN-CHAIN" +
      (shieldConfig.enabled ? "+SHIELD" : "") +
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
      "parser-control-flow-state-integrity",
      "typed-block-entry-exit-validation",
      "transient-string-buffer-reference-cleanup",
      "consumed-ciphertext-byte-zeroing",
      "runtime-memory-reference-integrity",
      "runtime-memory-dense-cardinality-validation",
      "opcode-map-reference-integrity-v3",
      "cross-layer-opcode-map-manifest-v3",
      ...(shieldConfig.enabled && shieldConfig.executorCheck ? ["executor-runtime-compatibility-check"] : []),
      ...(shieldConfig.enabled && shieldConfig.trapProtection ? ["vxc-trap-static-canary", "vxc-trap-function-reference", "vxc-trap-periodic-integrity"] : []),
      ...(shieldConfig.enabled ? ["modular-payload-validation", "modular-instruction-validation", "modular-opcode-validation", "modular-runtime-validation", "modular-entry-and-periodic-coordination"] : []),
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
      controlFlowIntegrity: true,
      typedParserBlockValidation: true,
      stringExposureReduction: true,
      runtimeMemoryIntegrity: true,
      multiLayerIntegrityV3: true,
      executorCheck: Boolean(shieldConfig.enabled && shieldConfig.executorCheck),
      trapProtection: Boolean(shieldConfig.enabled && shieldConfig.trapProtection),
      modularProtection: Boolean(shieldConfig.enabled),
      loadstring: false,
      onlineAuthorization: Boolean(onlineAuth),
      serverSignedTicket: Boolean(onlineAuth),
      offlineProtectionV2: Boolean(offlineV2),
      encryptedPayload: Boolean(shieldConfig.enabled && shieldConfig.encryptTables),
      antiDump: Boolean(shieldConfig.enabled && shieldConfig.antiDump),
      antiDecompile: Boolean(shieldConfig.enabled && shieldConfig.antiDecompile),
      runtimeAttestation: Boolean(shieldConfig.enabled && shieldConfig.antiHook),
      antiDebug: Boolean(shieldConfig.enabled && shieldConfig.antiDebug),
      poisonOnTamper: Boolean(shieldConfig.enabled && shieldConfig.poisonOnTamper),
      autoKick: Boolean(shieldConfig.enabled && shieldConfig.autoKick),
      placeLock: Boolean(shieldConfig.enabled && shieldConfig.lockPlace.length > 0),
      userLock: Boolean(shieldConfig.enabled && shieldConfig.lockUser.length > 0),
      randomizedRuntimeNames: Boolean(shieldConfig.enabled && shieldConfig.randomizeNames),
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
