
/**
 * VXC Instruction Set
 * Core IR opcodes + Protection VM opcodes.
 *
 * Protection opcodes (0x20+) virtualize every shield check so
 * anti-tamper / integrity / anti-debug / locks never appear as
 * plain named Lua functions that can be nop'd in isolation.
 */

export const OPCODES = Object.freeze({
  // ---- Core IR (compiler / Node runtime) ----
  LOAD_CONST: 0x01,
  LOAD_VAR: 0x02,
  STORE_VAR: 0x03,
  BINARY: 0x04,
  UNARY: 0x05,
  GET_MEMBER: 0x06,
  GET_INDEX: 0x07,
  CALL: 0x08,
  RETURN: 0x09,
  JUMP: 0x0A,
  JUMP_IF_FALSE: 0x0B,
  POP: 0x0C,
  SET_MEMBER: 0x0D,
  SET_INDEX: 0x0E,

  // ---- Protection VM instruction set ----
  // Each maps to one shield capability. Handlers live in
  // src/vm/protection-instructions.js and are emitted into the
  // Luau word-instruction VM as opaque dispatch cases.
  PROT_NOP: 0x20,
  PROT_MODULES: 0x21, // opcode-map + payload + runtime-ref check
  PROT_ANTI_HOOK: 0x22, // builtin attestation / semantic canary
  PROT_EXECUTOR: 0x23, // executor / environment probe
  PROT_ANTI_DEBUG: 0x24, // debug / hook / timing / NaN / GUID / env-log
  PROT_LOCK: 0x25, // PlaceId / UserId / requireGame lock
  PROT_TRAP: 0x26, // trap-protection integrity
  PROT_HEARTBEAT: 0x27, // periodic re-arm / session keep-alive
  PROT_MAYBE_FAIL: 0x28, // poison + delayed auto-kick
  PROT_INTEGRITY: 0x29, // full multi-lane integrity (check)
  PROT_ATTEST: 0x2A, // runtime builtin attestation snapshot verify
  PROT_WATERMARK: 0x2B, // watermark bind / leak-trace probe
  PROT_DEAD: 0x2C, // dead-code / opaque-predicate island
  PROT_ENV_SCAN: 0x2D, // full environment scan suite
  PROT_POISON: 0x2E, // mark + poison state
  PROT_WIPE: 0x2F // one-shot payload wipe
});

export const INSTRUCTION_NAMES = Object.freeze(
  Object.fromEntries(
    Object.entries(OPCODES).map(([name, code]) => [code, name])
  )
);

/** Protection opcodes only (for filter / emission). */
export const PROTECTION_OPCODES = Object.freeze(
  Object.fromEntries(
    Object.entries(OPCODES).filter(([, code]) => code >= 0x20)
  )
);

/** Stable list of protection opcode names in dispatch order. */
export const PROTECTION_ORDER = Object.freeze([
  "PROT_NOP",
  "PROT_MODULES",
  "PROT_ANTI_HOOK",
  "PROT_EXECUTOR",
  "PROT_ANTI_DEBUG",
  "PROT_LOCK",
  "PROT_TRAP",
  "PROT_HEARTBEAT",
  "PROT_MAYBE_FAIL",
  "PROT_INTEGRITY",
  "PROT_ATTEST",
  "PROT_WATERMARK",
  "PROT_DEAD",
  "PROT_ENV_SCAN",
  "PROT_POISON",
  "PROT_WIPE"
]);
