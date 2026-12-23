import { generateKeyPairSync } from "node:crypto";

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

console.log("=== VXC KEY GENERATOR ===\n");

console.log(
  "VXC_SIGNING_PRIVATE_KEY_B64=" +
  Buffer.from(keys.privateKey).toString("base64")
);

console.log(
  "VXC_SIGNING_PUBLIC_KEY_B64=" +
  Buffer.from(keys.publicKey).toString("base64")
);

console.log("\nGeneration completed.");
console.log("Never publish the private key.");

const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
  privateKeyEncoding: {
    type: "pkcs8",
    format: "pem"
  },
  publicKeyEncoding: {
    type: "spki",
    format: "pem"
  }
});

console.log("\n=== VXC ED25519 KEY PAIR ===\n");

console.log(
  "VXC_SIGNING_PRIVATE_KEY_B64=" +
  Buffer.from(privateKey, "utf8").toString("base64")
);

console.log(
  "VXC_SIGNING_PUBLIC_KEY_B64=" +
  Buffer.from(publicKey, "utf8").toString("base64")
);

console.log("\nKeep the private key secret.");
