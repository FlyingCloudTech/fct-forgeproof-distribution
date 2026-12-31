import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { TextDecoder } from "node:util";

import { assignedCountry, isKnown, assessFields } from "./known.mjs";

const v2Flags = ["requireKnownModel", "requireKnownProvider", "requireCountry", "sourceOnly"];
const policyFields = ["version", "organizations", "repositories"];
const ruleFields = [
  "mode", "allowedProviders", "allowedModels", "allowedCountries", "requireModel", "requireObserved",
];
const receiptFields = ["fileHash", "modelName", "modelProvider", "countryOfOrigin"];
const reserved = new Set(["__proto__", "prototype", "constructor"]);

class InvalidInput extends Error {}

function check(condition, message) {
  if (!condition) throw new InvalidInput(message);
}

// Copy only own enumerable data properties. Never invoke input getters.
function record(value, label, fields) {
  check(value !== null && typeof value === "object" && !Array.isArray(value),
    `${label} must be an object`);
  const proto = Object.getPrototypeOf(value);
  check(proto === Object.prototype || proto === null, `${label} has an invalid prototype`);
  const result = Object.create(null);
  for (const key of Reflect.ownKeys(value)) {
    check(typeof key === "string" && !reserved.has(key.toLowerCase()),
      `${label} contains an invalid key`);
    check(!fields || fields.includes(key), `${label} contains an unknown field`);
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(descriptor?.enumerable && Object.hasOwn(descriptor, "value"),
      `${label} must contain only enumerable data properties`);
    result[key] = descriptor.value;
  }
  return result;
}

function scopeName(value, repository) {
  const label = repository ? "repository" : "organization";
  check(typeof value === "string", `Invalid ${label}`);
  const parts = value.split("/");
  check(repository ? parts.length >= 2 : parts.length === 1, `Invalid ${label}`);
  for (const part of parts) {
    check(/^[A-Za-z0-9_.-]+$/.test(part) && part !== "." && part !== ".." &&
      !reserved.has(part.toLowerCase()), `Invalid ${label}`);
  }
  return value.toLowerCase();
}

function declaration(value, label) {
  check(typeof value === "string" && value.length > 0 && value === value.trim() &&
    /^[\x20-\x7e]+$/.test(value), `${label} must be a nonempty printable ASCII string`);
  return value.toLowerCase();
}

function country(value, label) {
  check(typeof value === "string" && /^[A-Za-z]{2}$/.test(value),
    `${label} must be a two-letter country code`);
  return value.toUpperCase();
}

function allowlist(value, label, normalize) {
  check(Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype &&
    value.length > 0 && Reflect.ownKeys(value).length === value.length + 1,
    `${label} must be a nonempty dense array`);
  const entries = new Set();
  for (let i = 0; i < value.length; i++) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
    check(descriptor?.enumerable && Object.hasOwn(descriptor, "value"),
      `${label} contains an invalid entry`);
    const entry = normalize(descriptor.value, label);
    check(!entries.has(entry), `${label} contains a duplicate entry`);
    entries.add(entry);
  }
  return [...entries].sort();
}

function normalizeRule(value, label, version) {
  const input = record(value, label, version === 2 ? [...ruleFields, ...v2Flags] : ruleFields);
  check(input.mode === "audit" || input.mode === "enforce",
    `${label}.mode must be audit or enforce`);
  if (Object.hasOwn(input, "requireModel")) {
    check(typeof input.requireModel === "boolean", `${label}.requireModel must be boolean`);
  }
  if (Object.hasOwn(input, "requireObserved")) {
    check(typeof input.requireObserved === "boolean", "requireObserved must be boolean");
  }
  const rule = Object.create(null);
  if (input.requireObserved) rule.requireObserved = true;
  rule.mode = input.mode;
  rule.requireModel = input.requireModel ?? false;
  if (version === 2) {
    for (const flag of v2Flags) {
      if (Object.hasOwn(input, flag)) check(typeof input[flag] === "boolean", `${label}.${flag} must be boolean`);
      if (input[flag]) rule[flag] = true;
    }
  }
  for (const field of ["allowedProviders", "allowedModels", "allowedCountries"]) {
    if (Object.hasOwn(input, field)) {
      rule[field] = allowlist(input[field], `${label}.${field}`,
        field === "allowedCountries" ? country : declaration);
      if (version === 2) {
        check(rule[field].every(value => field === "allowedCountries" ? assignedCountry(value) !== null : isKnown(value)),
          `${label}.${field} contains a placeholder or unsupported value`);
      }
    }
  }
  check(rule.requireKnownModel || rule.requireKnownProvider || rule.requireCountry ||
    rule.requireObserved || rule.requireModel || rule.allowedProviders || rule.allowedModels || rule.allowedCountries,
    `${label} must contain at least one active constraint`);
  return rule;
}

function normalizeScopes(value, repository, version) {
  const label = repository ? "repositories" : "organizations";
  const input = record(value, label);
  const scopes = Object.create(null);
  for (const key of Object.keys(input)) {
    const name = scopeName(key, repository);
    check(!Object.hasOwn(scopes, name), `${label} contains a duplicate scope`);
    scopes[name] = normalizeRule(input[key], `${label}.${name}`, version);
  }
  const sorted = Object.create(null);
  for (const name of Object.keys(scopes).sort()) sorted[name] = scopes[name];
  return sorted;
}

function normalizePolicy(value) {
  const input = record(value, "policy", policyFields);
  check(input.version === 1 || input.version === 2, "policy.version must be 1 or 2");
  return {
    version: input.version,
    organizations: normalizeScopes(input.organizations, false, input.version),
    repositories: normalizeScopes(input.repositories, true, input.version),
  };
}

function normalizeReceipt(value, version) {
  const input = record(value, "receipt", receiptFields);
  check(typeof input.fileHash === "string" && /^sha256:[0-9a-fA-F]{64}$/.test(input.fileHash),
    "receipt.fileHash must be sha256: followed by 64 hexadecimal digits");
  if (version === 2) {
    const fields = { ...input, source: true };
    check(assessFields(fields, {}).pass, "Malformed receipt declarations");
    function optional(key, normalize) {
      if (!Object.hasOwn(input, key)) return undefined;
      check(typeof input[key] === "string", `Invalid receipt.${key}`);
      return isKnown(input[key], key === "countryOfOrigin") ? normalize(input[key], `receipt.${key}`) : undefined;
    }
    return {
      provider: optional("modelProvider", declaration),
      country: optional("countryOfOrigin", country),
      model: optional("modelName", declaration),
    };
  }
  return {
    provider: declaration(input.modelProvider, "receipt.modelProvider"),
    country: country(input.countryOfOrigin, "receipt.countryOfOrigin"),
    model: Object.hasOwn(input, "modelName")
      ? declaration(input.modelName, "receipt.modelName")
      : undefined,
  };
}

function failed(message, evaluatedPolicyHash = null) {
  return { pass: false, failures: [message], warnings: [], evaluatedPolicyHash };
}

/**
 * Evaluate a receipt projection against a locally trusted policy.
 * The digest identifies the entire normalized policy, including unmatched rules.
 */
export function evaluatePolicy(policy, repository, receipt, verifiedOrigin) {
  // Only v1 accepts a caller's origin assertion. Verified context stays private.
  return evaluate(policy, repository, receipt, verifiedOrigin);
}

function evaluate(policy, repository, receipt, verifiedOrigin, evidence) {
  let evaluatedPolicyHash = null;
  try {
    const normalized = normalizePolicy(policy);
    evaluatedPolicyHash = "sha256:" + createHash("sha256")
      .update(JSON.stringify(normalized), "utf8").digest("hex");
    const name = scopeName(repository, true);
    const org = name.split("/")[0];
    const declared = normalizeReceipt(receipt, normalized.version);
    const applicable = [
      [`organizations.${org}`, normalized.organizations[org]],
      [`repositories.${name}`, normalized.repositories[name]],
    ].filter(([, rule]) => rule !== undefined);

    if (applicable.length === 0) {
      return failed("No applicable policy rule", evaluatedPolicyHash);
    }

    const failures = [];
    const warnings = [];
    const notApplicable = [];
    const active = applicable.filter(([scope, rule]) => {
      if (!rule.sourceOnly || !evidence?.nonSource) return true;
      notApplicable.push(scope);
      return false;
    });
    const enforce = active.some(([, rule]) => rule.mode === "enforce");
    const violations = enforce ? failures : warnings;
    for (const [scope, rule] of active) {
      const observed = normalized.version === 1 ? verifiedOrigin === "observed" : evidence?.observed;
      if (rule.requireObserved && !observed) {
        violations.push(scope + ": verified observed provenance is required");
      }
      if (rule.requireKnownProvider && !declared.provider && !rule.allowedProviders) {
        violations.push(`${scope}: a known modelProvider is required`);
      }
      if (rule.requireCountry && !declared.country && !rule.allowedCountries) {
        violations.push(`${scope}: a known countryOfOrigin is required`);
      }
      if (rule.allowedProviders && !rule.allowedProviders.includes(declared.provider)) {
        violations.push(`${scope}: declared modelProvider is not allowed`);
      }
      if (declared.model === undefined) {
        if (rule.requireModel || rule.requireKnownModel || rule.allowedModels) {
          violations.push(`${scope}: a declared modelName is required`);
        }
      } else if (rule.allowedModels && !rule.allowedModels.includes(declared.model)) {
        violations.push(`${scope}: declared modelName is not allowed`);
      }
      if (rule.allowedCountries && !rule.allowedCountries.includes(declared.country)) {
        violations.push(`${scope}: declared countryOfOrigin is not allowed`);
      }
    }
    const result = { pass: failures.length === 0, failures, warnings, evaluatedPolicyHash };
    if (notApplicable.length) result.notApplicable = notApplicable;
    return result;
  } catch (error) {
    return failed(error instanceof InvalidInput ? error.message : "Invalid policy evaluation input",
      evaluatedPolicyHash);
  }
}

// JSON.parse normally discards earlier duplicate keys. Count all source member
// names, including escaped spellings, and compare with the surviving members.
function readJson(path, label) {
  let source;
  try {
    source = new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(path));
  } catch {
    throw new InvalidInput(`Cannot read ${label} as UTF-8`);
  }
  return parseDocument(source, label);
}

export function parseDocument(source, label) {
  let parsed;
  let members = 0;
  try {
    parsed = JSON.parse(source, function (key, value) {
      if (value !== null && typeof value === "object" && !Array.isArray(value)) {
        members += Object.keys(value).length;
      }
      return value;
    });
  } catch {
    throw new InvalidInput(`Invalid ${label} JSON`);
  }
  let names = 0;
  for (const token of source.matchAll(/"(?:[^"\\]|\\.)*"\s*:?/g)) {
    if (token[0].endsWith(":")) names++;
  }
  check(names === members, `${label} JSON contains duplicate keys`);
  return parsed;
}

// Called only after signature and artifact digest verification.
function isBuildBotSnapshot(payload, artifact) {
  const recorder = "lifeos-provenance-recorder";
  const { actor, tool } = payload;
  if (artifact === undefined || Object.hasOwn(payload, "model") || tool?.name !== recorder ||
      !((actor?.id === "BuildBot" && actor.kind === "agent") ||
        (actor?.id === recorder && actor.kind === "service"))) return false;

  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(artifact);
    const snapshot = parseDocument(text, "snapshot");
    return snapshot?.schema === "lifeos.task-completion-snapshot.v1" &&
      snapshot.agent === "BuildBot" && snapshot.project === payload.project;
  } catch {
    // An ordinary source artifact need not be JSON. Keep source rules active.
    return false;
  }
}

async function evaluateEvidence(policy, repository, bundle, origin, trust, artifact) {
  const input = record(bundle, "evidence", ["receipt", "lifecycle", "parents"]);
  check(policy?.version === 2 && input.receipt && input.lifecycle, "Expected v2 policy and lifecycle evidence");
  const { verifyEvidence } = await import("./audit.mjs");
  if (artifact !== undefined) input.artifactSha256 = createHash("sha256").update(artifact).digest("hex");
  let report;
  try {
    report = verifyEvidence({ ...input, origin, trust });
  } catch {
    return failed("Evidence verification failed");
  }
  const { receipt, lifecycle: { payload } } = input;
  if (payload.project !== repository ||
      report.stage !== payload.stage || (artifact !== undefined && !report.artifactChecked)) {
    return failed("Evidence scope or artifact mismatch");
  }
  const { modelName, modelProvider, countryOfOrigin } = receipt;
  const source = payload.stage === "source-write";
  const observed = source && isKnown(modelName) && isKnown(modelProvider) &&
    report.model?.name === modelName && report.model?.provider === modelProvider &&
    payload.model?.name === modelName && payload.model?.provider === modelProvider;
  // A redacted or conflicting model is not an absent model.
  const nonSource = ["commit", "build", "deployment", "rollback"].includes(payload.stage) ||
    (source && isBuildBotSnapshot(payload, artifact));
  return evaluate(policy, repository, {
    fileHash: "sha256:" + receipt.fileHash.replace(/^sha256:/, ""), modelName, modelProvider, countryOfOrigin,
  }, undefined, { observed, nonSource });
}

async function main(args) {
  const verified = args[2] === "--evidence";
  if (verified ? ![6, 7].includes(args.length) : args.length !== 3) {
    console.error("Usage: node integrations/policy.mjs POLICY.json ORG/REPO RECEIPT.json");
    console.error("   or: node integrations/policy.mjs POLICY.json ORG/REPO --evidence EVIDENCE.json ORIGIN TRUST.json [ARTIFACT]");
    return 2;
  }
  try {
    const [policyPath, repository, receiptPath] = args;
    const policy = readJson(policyPath, "policy");
    const result = verified
      ? await evaluateEvidence(policy, repository, readJson(args[3], "evidence"), args[4],
        readJson(args[5], "trust"), args.length === 7
          ? readFileSync(args[6]) : undefined)
      : evaluatePolicy(policy, repository, readJson(receiptPath, "receipt"));
    console.log(JSON.stringify(result));
    return result.pass ? 0 : 1;
  } catch (error) {
    console.log(JSON.stringify(failed(
      error instanceof InvalidInput ? error.message : "Unable to evaluate policy",
    )));
    return 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  // audit.mjs imports parseDocument from this module. Let module evaluation finish first.
  main(process.argv.slice(2)).then(code => { process.exitCode = code; });
}
