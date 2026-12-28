# VXC Security Configuration

## Package HMAC (Node.js package pipeline)

The `VXC-PACK-1` package pipeline signs package data with HMAC-SHA-256 when
`VXC_PACKAGE_AUTH_SECRET` is configured. The secret must contain at least 32
UTF-8 bytes and must remain in the trusted server environment.

Production now fails closed: when `NODE_ENV=production` or
`VERCEL_ENV=production`, package creation and verification require a valid
`VXC_PACKAGE_AUTH_SECRET`. `VXC_REQUIRE_PACKAGE_HMAC=1` enables the same strict
requirement outside production. Development remains backward-compatible when
strict mode is not enabled.

Generate a secret outside the source tree, for example:

```sh
openssl rand -base64 48
```

Configure the generated value as `VXC_PACKAGE_AUTH_SECRET` in the deployment
provider's server-side environment settings. Do not commit it to Git, include
it in exported Luau, or send it to a client. Keep `VXC_REQUIRE_PACKAGE_HMAC=1`
in production configuration as an explicit declaration even though production
mode also enforces it.

## Stage 2 authenticated encryption

`src/security/stage2/secure-package.js` provides server-side authenticated
package encryption using AES-256-GCM in two layers. Supply a secret of at least
32 UTF-8 bytes through `VXC_PACKAGE_SECRET` or the function options. This
protects serialized packages handled by trusted server components. It is not
wired into the client-side Luau exporter: embedding the decryption secret in a
client script would expose it to the script recipient and would not provide
meaningful confidentiality against that recipient.

## Scope and limitations

- HMAC authenticates packages only where verification occurs in a trusted
  Node.js environment holding the secret.
- The Luau runtime's existing instruction, cell, parser, and state checks remain
  separate client-side tamper-detection layers. They are not a cryptographic
  signature and cannot make client-executed code impossible to inspect.
- Never treat local anti-debug or timing checks as proof of tampering by
  themselves; runtime variability can cause false positives.
