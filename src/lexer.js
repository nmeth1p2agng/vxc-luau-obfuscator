
const KEYWORDS = new Set([
  "and", "break", "continue", "do", "else",
  "elseif", "end", "export", "false", "for",
  "function", "if", "in", "local", "nil",
  "not", "or", "repeat", "return", "then",
  "true", "type", "until", "while"
]);

const OPERATORS = [
  "...", "//", "==", "~=", "<=", ">=",
  "::", "..", "+=", "-=", "*=", "/=",
  "%=", "^=", "->"
];

export function tokenize(source) {
  const tokens = [];
  let i = 0, line = 1, column = 1;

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
      type, value,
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
        const end = source.indexOf(
          close,
          i + longComment[0].length
        );

        if (end < 0) {
          throw new SyntaxError("Unclosed long comment");
        }

        advance(source.slice(i, end + close.length));
      } else {
        const comment = rest.match(/^--[^\n]*/)[0];
        advance(comment);
      }
      continue;
    }

    const longString = /^\[(=*)\[/.exec(rest);

    if (longString) {
      const close = `]${longString[1]}]`;
      const end = source.indexOf(
        close,
        i + longString[0].length
      );

      if (end < 0) {
        throw new SyntaxError("Unclosed long string");
      }

      const value = source.slice(
        i, end + close.length
      );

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
        throw new SyntaxError(
          `Unclosed string at ${line}:${column}`
        );
      }

      const value = rest.slice(0, j);
      advance(value);
      add("string", value, startLine, startColumn);
      continue;
    }

    const number =
      /^(?:0[xX][\da-fA-F]+(?:\.[\da-fA-F]*)?(?:[pP][+-]?\d+)?|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/.exec(rest);

    if (number) {
      advance(number[0]);
      add("number", number[0], startLine, startColumn);
      continue;
    }

    const identifier = /^[a-zA-Z_]\w*/.exec(rest);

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

    const operator = OPERATORS.find(
      op => rest.startsWith(op)
    );

    if (operator) {
      advance(operator);
      add("operator", operator, startLine, startColumn);
      continue;
    }

    if ("+-*/%^#=<>()[\]{}.,;:".includes(rest[0])) {
      const value = rest[0];
      advance(value);
      add("operator", value, startLine, startColumn);
      continue;
    }

    throw new SyntaxError(
      `Unexpected character '${rest[0]}' at ${line}:${column}`
    );
  }

  tokens.push({
    type: "eof",
    value: "<eof>",
    line,
    column
  });

  return tokens;
}
