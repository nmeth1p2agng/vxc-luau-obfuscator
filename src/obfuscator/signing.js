import {
  createHash,
  timingSafeEqual
} from "node:crypto";

export const VXC_PACKAGE_VERSION = "6.0.0";
export const VXC_PACKAGE_FORMAT = "VXC-PACK-1";

const SUPPORTED_PACKAGE_VERSIONS = new Set([
  "5.0.0",
  VXC_PACKAGE_VERSION
]);

const MAX_DATA_LENGTH = 1_500_000;

function calculateChecksum(data) {
  return createHash("sha256")
    .update(data, "utf8")
    .digest("hex");
}

function validateData(data) {
  if (typeof data !== "string" || data.length === 0) {
    throw new Error("Invalid package data.");
  }

  if (data.length > MAX_DATA_LENGTH) {
    throw new Error("Package data exceeds size limit.");
  }

  if (!/^[A-Za-z0-9_-]+$/.test(data)) {
    throw new Error("Invalid package encoding.");
  }
}

export function createPackage({ format, data }) {
  if (format !== VXC_PACKAGE_FORMAT) {
    throw new Error("Unsupported package format.");
  }

  validateData(data);

  return {
    format,
    version: VXC_PACKAGE_VERSION,
    checksum: calculateChecksum(data),
    data
  };
}

export function verifyPackage(pkg) {
  if (!pkg || typeof pkg !== "object" || Array.isArray(pkg)) {
    throw new Error("Invalid package structure.");
  }

  const {
    format,
    version,
    checksum,
    data
  } = pkg;

  if (format !== VXC_PACKAGE_FORMAT) {
    throw new Error("Unsupported package format.");
  }

  if (!SUPPORTED_PACKAGE_VERSIONS.has(version)) {
    throw new Error("Unsupported package version.");
  }

  validateData(data);

  if (
    typeof checksum !== "string" ||
    !/^[a-f0-9]{64}$/.test(checksum)
  ) {
    throw new Error("Invalid package checksum.");
  }

  const expectedBytes = Buffer.from(checksum, "hex");

  const actualBytes = Buffer.from(
    calculateChecksum(data),
    "hex"
  );

  if (
    expectedBytes.length !== actualBytes.length ||
    !timingSafeEqual(expectedBytes, actualBytes)
  ) {
    throw new Error("Package checksum mismatch.");
  }

  return pkg;
}
