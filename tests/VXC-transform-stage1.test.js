import test from "node:test";
import assert from "node:assert/strict";
import { exportLuau } from "../src/obfuscator/luau-exporter.js";

test("Stage 1 transformation is deterministic when an explicit seed is supplied", () => {
  const source = [
    "local title = 'VXC Stage One'",
    "local count = 7",
    "if count > 3 then",
    "  print(title, count)",
    "end",
    "return count"
  ].join("\n");

  const first = exportLuau(source, { seed: 24681357, protection: false });
  const second = exportLuau(source, { seed: 24681357, protection: false });

  assert.equal(first.source, second.source);
  assert.equal(first.instructionCount, second.instructionCount);
});

test("Stage 1 transformation changes the encoded layout across different seeds", () => {
  const source = "local value = 'fragment this literal' return value";
  const first = exportLuau(source, { seed: 13579, protection: false });
  const second = exportLuau(source, { seed: 97531, protection: false });

  assert.notEqual(first.source, second.source);
  assert.equal(first.instructionCount, second.instructionCount);
});

test("Stage 1 keeps the original source out of the generated runtime", () => {
  const source = "local stageMarker = 'VXC_PRIVATE_STAGE_MARKER' return stageMarker";
  const result = exportLuau(source, { seed: 112233, protection: false });

  assert.equal(result.source.includes("VXC_PRIVATE_STAGE_MARKER"), false);
  assert.equal(result.transforms.perWordInstruction, true);
  assert.equal(result.transforms.literalSealing, true);
});
