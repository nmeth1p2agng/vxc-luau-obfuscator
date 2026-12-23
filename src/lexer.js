const KEYWORDS = new Set([
  "and", "break", "do", "else", "elseif",
  "end", "false", "for", "function", "if",
  "in", "local", "nil", "not", "or",
  "repeat", "return", "then", "true",
  "until", "while"
]);

export function tokenize(source) {
  const tokens = [];
  const pattern =
    /\s+|--.*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\d+(?:\.\d+)?|[a-zA-Z_]\w*|\.{3}|==|~=|<=|>=|\/\/|\.\.|[+\-*/%^#=<>()[\]{}.,;:]/gy;

  let position = 0;

  while (position < source.length) {
    pattern.lastIndex = position;

    const match = pattern.exec(source);

    if (!match) {
      throw new Error(
        `Unexpected character at position ${position}`
      );
    }

    const value = match[0];
    position = pattern.lastIndex;

    if (/^\s+$/.test(value) || value.startsWith("--")) {
      continue;
    }

    let type = "operator";

    if (KEYWORDS.has(value)) {
      type = "keyword";
    } else if (/^[a-zA-Z_]\w*$/.test(value)) {
      type = "identifier";
    } else if (/^\d/.test(value)) {
      type = "number";
    } else if (/^["']/.test(value)) {
      type = "string";
    }

    tokens.push({
      type,
      value
    });
  }

  return tokens;
}
