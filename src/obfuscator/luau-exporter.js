const MAX_SOURCE_SIZE = 100_000;

export function exportLuau(source) {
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

  // Preserve source exactly.
  // Do not modify syntax or change program behavior.
  return {
    format: "VXC-LUAU-SOURCE-1",
    version: "7.0.0",
    extension: ".luau",
    source
  };
}
