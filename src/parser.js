export function parse(tokens) {
  if (!Array.isArray(tokens)) {
    throw new TypeError("Invalid token input");
  }

  return {
    type: "Program",
    body: tokens.map((token) => ({
      type: token.type,
      value: token.value
    }))
  };
}
