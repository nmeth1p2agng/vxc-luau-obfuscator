
export const OPCODES = Object.freeze({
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
  SET_INDEX: 0x0E
});

export const INSTRUCTION_NAMES = Object.freeze(
  Object.fromEntries(
    Object.entries(OPCODES).map(([name, code]) => [
      code,
      name
    ])
  )
);
