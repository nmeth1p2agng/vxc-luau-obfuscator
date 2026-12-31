import test from "node:test";
import assert from "node:assert/strict";
import { exportLuau } from "../src/obfuscator/luau-exporter.js";

test("Stage 2 separates recipe and fragment sealing domains", () => {
  const result = exportLuau(
    'local message = "VXC_STAGE2_STRING_MARKER" local count = 271 return message, count',
    { seed: 20261231, protection: false }
  );

  assert.match(result.source, /_unseal_cell\(i,domain\)/);
  assert.match(result.source, /_unseal_cell\(i,1\)/);
  assert.match(result.source, /_unseal_cell\(fidx\[k\],2\)/);
  assert.equal(result.source.includes("VXC_STAGE2_STRING_MARKER"), false);
});

test("Stage 2 binds each recipe to its expected token semantic", () => {
  const result = exportLuau(
    'local label = "hello" local amount = 42 return label, amount',
    { seed: 808080, protection: false }
  );

  assert.match(result.source, /recipeSemantic~=expectedSemantic/);
  assert.match(result.source, /G\(a,s\)/);
});

test("Stage 2 output remains deterministic for an explicit seed", () => {
  const source = 'local text = "same seed" local n = 123 return text, n';
  const options = { seed: 444222, protection: false };
  assert.equal(exportLuau(source, options).source, exportLuau(source, options).source);
});
