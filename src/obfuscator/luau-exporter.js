
import { createHash } from "node:crypto";
import { tokenize } from "../lexer.js";

const MAX_SOURCE_SIZE = 100_000;
const MAX_TOKENS = 50_000;

function hashTokens(tokens) {
  const canonical = tokens
    .filter(token => token.type !== "eof")
    .map(token => `${token.type}:${token.value}`)
    .join("\u001f");

  return createHash("sha256")
    .update(canonical, "utf8")
    .digest("hex");
}

function sameTokenSequence(actual, expected) {
  const filtered = actual.filter(
    token => token.type !== "eof"
  );

  return (
    filtered.length === expected.length &&
    filtered.every((token, index) =>
      token.type === expected[index].type &&
      token.value === expected[index].value
    )
  );
}

function needsSeparator(left, right) {
  if (
    left.type === "number" &&
    (right.type === "identifier" ||
     right.type === "keyword")
  ) {
    return true;
  }

  try {
    return !sameTokenSequence(
      tokenize(left.value + right.value),
      [
        { type: left.type, value: left.value },
        { type: right.type, value: right.value }
      ]
    );
  } catch {
    return true;
  }
}

function compactTokens(tokens) {
  const significant = tokens.filter(
    token => token.type !== "eof"
  );

  let output = "";

  for (let index = 0; index < significant.length; index++) {
    const current = significant[index];
    const previous = significant[index - 1];

    if (previous && needsSeparator(previous, current)) {
      output += " ";
    }

    output += current.value;
  }

  return output;
}

export function exportLuau(source, options = {}) {
  if (typeof source !== "string") {
    throw new TypeError("Source must be a string.");
  }

  if (!source.trim()) {
    throw new Error("Empty Luau source.");
  }

  if (Buffer.byteLength(source, "utf8") > MAX_SOURCE_SIZE) {
    throw new Error("Source code too large.");
  }

  if (source.includes("\0")) {
    throw new Error("Source contains invalid null character.");
  }

  const tokens = tokenize(source);
  const significant = tokens.filter(
    token => token.type !== "eof"
  );

  if (significant.length > MAX_TOKENS) {
    throw new Error("Source contains too many tokens.");
  }

  const sourceIntegrity = hashTokens(tokens);

  const transformed = options.compact === false
    ? source
    : compactTokens(tokens);

  const outputTokens = tokenize(transformed);
  const outputIntegrity = hashTokens(outputTokens);

  if (sourceIntegrity !== outputIntegrity) {
    throw new Error("Transformation integrity check failed.");
  }

  return {
    format: "VXC-LUAU-SOURCE-1",
    version: "7.1.0",
    extension: ".luau",
    protection: "VXC-SOURCE-TRANSFORM-1",

    transforms: {
      commentStripping: true,
      whitespaceCompaction: options.compact !== false,
      stringPreservation: true,
      tokenIntegrityCheck: true,
      identifierRenaming: false
    },

    tokenCount: significant.length,
    originalBytes: Buffer.byteLength(source, "utf8"),
    outputBytes: Buffer.byteLength(transformed, "utf8"),

    sourceIntegrity,
    outputIntegrity,

    source: transformed
  };
}
