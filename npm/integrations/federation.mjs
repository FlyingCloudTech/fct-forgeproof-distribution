import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";

const HEX = /^[a-f0-9]{64}$/;
const DIGEST = /^(?:sha256:)?([a-f0-9]{64})$/;
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/;
const FORMAT = "forgeproof-public-evidence-v1";
const FIELDS = [
  "receiptVersion", "fileHash", "entryHash", "prevEntryHash",
  "modelName", "modelProvider", "countryOfOrigin", "signature", "publicKey",
];

function requireValid(condition, message) {
  if (!condition) throw new Error(message);
}

function record(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactFields(value, fields) {
  return record(value) && Object.keys(value).length === fields.length &&
    fields.every(field => Object.hasOwn(value, field));
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function plainHash(value) {
  return typeof value === "string" && value.length === 64 && HEX.test(value);
}

function digest(value) {
  const match = typeof value === "string" && DIGEST.exec(value);
  requireValid(match && match[0] === value, "Invalid SHA-256 file digest");
  return match[1];
}

function origin(value) {
  requireValid(typeof value === "string", "Expected an HTTPS origin");
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Invalid instance origin");
  }
  requireValid(
    url.protocol === "https:" && url.origin === value &&
      !url.hostname.endsWith("."),
    "Expected a canonical HTTPS origin without a trailing slash",
  );
  return value;
}

export function trustedPins(instance, trust) {
  origin(instance);
  requireValid(
    exactFields(trust, ["version", "instances"]) &&
      trust.version === 1 && record(trust.instances),
    "Invalid trust configuration",
  );
  for (const [name, pins] of Object.entries(trust.instances)) {
    origin(name);
    requireValid(Array.isArray(pins), "Invalid pin list");
    for (const pin of pins) requireValid(plainHash(pin), "Invalid SPKI pin");
  }
  requireValid(
    Object.hasOwn(trust.instances, instance) && trust.instances[instance].length > 0,
    "No trusted pins for instance",
  );
  return trust.instances[instance];
}

function decodeBase64(value, size, label) {
  requireValid(
    typeof value === "string" && value.length === 4 * Math.ceil(size / 3),
    `Invalid ${label} length`,
  );
  const bytes = Buffer.from(value, "base64");
  requireValid(
    bytes.length === size && bytes.toString("base64") === value,
    `Invalid ${label} encoding`,
  );
  return bytes;
}

function timestamp(receipt) {
  const legacy = receipt.signedAt == null;
  const value = legacy ? receipt.createdAt : receipt.signedAt;
  requireValid(
    typeof value === "string" && TIME.test(value) &&
      Number.isFinite(Date.parse(value)),
    "Invalid receipt timestamp",
  );
  return legacy ? new Date(value).toISOString() : value;
}

function publicFields(receipt) {
  requireValid(record(receipt), "Expected a public receipt");
  const result = {};
  for (const field of FIELDS) {
    requireValid(Object.hasOwn(receipt, field), `Missing ${field}`);
    result[field] = receipt[field];
  }
  result.signedAt = Object.hasOwn(receipt, "signedAt") ? receipt.signedAt ?? null : null;
  if (result.signedAt === null) {
    requireValid(Object.hasOwn(receipt, "createdAt"), "Missing legacy timestamp");
    result.createdAt = receipt.createdAt;
  }
  return result;
}

function checkedReceipt(receipt, instance, trust, expectedFileHash) {
  const pins = trustedPins(instance, trust);
  const r = publicFields(receipt);
  requireValid(r.receiptVersion === "v1", "Unsupported receipt version");
  requireValid(digest(r.fileHash) === digest(expectedFileHash), "File digest mismatch");
  requireValid(plainHash(r.entryHash), "Invalid entry hash");
  requireValid(
    r.prevEntryHash === null || plainHash(r.prevEntryHash),
    "Invalid predecessor hash",
  );
  for (const field of ["modelName", "modelProvider", "countryOfOrigin"]) {
    const value = r[field];
    requireValid(
      typeof value === "string" && value.trim().length > 0 &&
        !/[|\u0000-\u001f\u007f]/u.test(value) &&
        Buffer.from(value, "utf8").toString("utf8") === value,
      `Invalid or ambiguous ${field}`,
    );
  }

  const time = timestamp(r);
  const entry = sha256([
    r.fileHash, r.modelName, r.modelProvider, r.countryOfOrigin,
    r.prevEntryHash ?? "genesis", time,
  ].join("|"));
  requireValid(entry === r.entryHash, "Entry hash mismatch");

  const der = decodeBase64(r.publicKey, 44, "Ed25519 SPKI");
  const key = createPublicKey({ key: der, type: "spki", format: "der" });
  requireValid(
    key.asymmetricKeyType === "ed25519" &&
      key.export({ type: "spki", format: "der" }).equals(der),
    "Expected a canonical Ed25519 SPKI",
  );
  requireValid(pins.includes(sha256(der)), "Untrusted signing key");
  const signature = decodeBase64(r.signature, 64, "Ed25519 signature");
  const payload = Buffer.from(`${entry}|${r.fileHash}|${time}`, "utf8");
  requireValid(verify(null, payload, key, signature), "Invalid receipt signature");
  return r;
}

export function verifyReceipt(receipt, instance, trust, expectedFileHash) {
  checkedReceipt(receipt, instance, trust, expectedFileHash);
  return true;
}

export function exportEvidence(receipt, instance, trust, expectedFileHash) {
  const checked = checkedReceipt(receipt, instance, trust, expectedFileHash);
  return JSON.stringify({ format: FORMAT, instance, receipt: checked }, null, 2);
}

export function importEvidence(json, instance, trust, expectedFileHash) {
  requireValid(typeof json === "string", "Expected evidence JSON text");
  const evidence = JSON.parse(json);
  requireValid(
    exactFields(evidence, ["format", "instance", "receipt"]) &&
      evidence.format === FORMAT && evidence.instance === instance,
    "Invalid evidence format or instance mismatch",
  );
  const r = evidence.receipt;
  const fields = [...FIELDS, "signedAt"];
  if (r?.signedAt === null) fields.push("createdAt");
  requireValid(exactFields(r, fields), "Unexpected evidence receipt fields");
  return checkedReceipt(r, instance, trust, expectedFileHash);
}

function main(args) {
  const [command, input, instance, trustPath, option, target] = args;
  requireValid(
    args.length === 6 && ["verify", "export", "import"].includes(command) &&
      ["--file", "--hash"].includes(option),
    "Usage: node integrations/federation.mjs <verify|export|import> <input.json> <https-origin> <trust.json> <--file path|--hash digest>",
  );
  const trust = JSON.parse(readFileSync(trustPath, "utf8"));
  const expected = option === "--file" ? sha256(readFileSync(target)) : target;
  const json = readFileSync(input, "utf8");
  if (command === "export") {
    console.log(exportEvidence(JSON.parse(json), instance, trust, expected));
  } else if (command === "import") {
    console.log(JSON.stringify(importEvidence(json, instance, trust, expected), null, 2));
  } else {
    verifyReceipt(JSON.parse(json), instance, trust, expected);
    console.log("Verified receipt signature, trusted signing key, entry hash and file digest.");
  }
}

if (process.argv[1] && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof SyntaxError ? "Invalid JSON input" : error.message);
    process.exitCode = 1;
  }
}
