
import { generateKeyPairSync } from "node:crypto";

const keys = generateKeyPairSync("ed25519", {
  privateKeyEncoding: {
    type: "pkcs8",
    format: "pem"
  },
  publicKeyEncoding: {
    type: "spki",
    format: "pem"
  }
});

console.log("=== VXC ED25519 KEY GENERATOR ===\n");

console.log(
  "VXC_SIGNING_PRIVATE_KEY_B64=" +
  Buffer.from(keys.privateKey, "utf8").toString("base64")
);

console.log(
  "VXC_SIGNING_PUBLIC_KEY_B64=" +
  Buffer.from(keys.publicKey, "utf8").toString("base64")
);

console.log("\nGeneration completed.");
console.log("IMPORTANT: Never publish the private key.");
