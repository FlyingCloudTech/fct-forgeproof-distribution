import { createHash, verify } from "node:crypto";
import { constants } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { looksLikeCredential } from "./otel.mjs";
import { isKnown, isStated } from "./known.mjs";
import { open } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { trustedPins, verifyReceipt } from "./federation.mjs";
import { parseDocument } from "./policy.mjs";

const sha = data => createHash("sha256").update(data).digest("hex");
const id = n => Number.isSafeInteger(n) && n > 0;
const matches = regex => s => typeof s === "string" && regex.test(s);
const digest = matches(/^[a-f0-9]{64}$/);
const label = matches(/^[^\p{Cc}\p{Cs}]{1,256}$/u);
const stages = ["source-write", "commit", "build", "deployment", "rollback"];
const stage = s => stages.includes(s);
const maxNodes = 518; // rollback, deployment, two builds, two commits, 512 writes
// Codes are stable and safe to print; messages and causes may hold private details.
class AuditError extends Error {
  constructor(code, message, cause) {
    super(message, {cause});
    this.code = code;
  }
}
export const diagnosticCode = e => e instanceof AuditError ? e.code : "UNKNOWN";
function check(ok, message = "Invalid evidence", code = "INVALID_EVIDENCE") {
  if (!ok) throw new AuditError(code, message);
}
async function tagged(code, work) {
  try {
    return await work();
  } catch (e) {
    throw new AuditError(e?.name === "TimeoutError" ? "LOOKUP_TIMEOUT" : code, e?.message, e);
  }
}

function fields(value, required, optional = {}) {
  check(value && typeof value === "object" && !Array.isArray(value));
  for (const key of Object.keys(value)) check(Object.hasOwn(required, key) || Object.hasOwn(optional, key));
  for (const [key, valid] of Object.entries(required)) check(Object.hasOwn(value, key) && valid(value[key]));
  for (const [key, valid] of Object.entries(optional)) if (Object.hasOwn(value, key)) check(valid(value[key]));
  return true;
}

// Reject non-JSON objects, sparse arrays and accessors before reading signed fields.
function validateData(value, depth = 0) {
  check(depth <= 24);
  if (value === null) return;
  if (typeof value !== "object") {
    check(["string", "boolean"].includes(typeof value) || Number.isFinite(value));
    return;
  }
  const array = Array.isArray(value);
  const proto = Object.getPrototypeOf(value);
  check(array ? proto === Array.prototype : proto === Object.prototype || proto === null);
  const keys = Reflect.ownKeys(value);
  if (array) check(keys.length === value.length + 1 && keys.every((k,i) => k === (i === value.length ? "length" : String(i))));
  for (const key of keys) {
    if (array && key === "length") continue;
    const d = Object.getOwnPropertyDescriptor(value, key);
    check(typeof key === "string" && key !== "__proto__" && d.enumerable && Object.hasOwn(d, "value"));
    if (depth === 0 && d.value === undefined && ["lifecycle","parents","artifactSha256"].includes(key)) continue;
    validateData(d.value, depth + 1);
  }
}

function canonical(x) {
  if (Array.isArray(x)) return "[" + x.map(canonical).join(",") + "]";
  if (x && typeof x === "object") return "{" + Object.keys(x).sort()
    .map(k => JSON.stringify(k) + ":" + canonical(x[k])).join(",") + "}";
  return JSON.stringify(x);
}

function timestamp(s) {
  return matches(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/)(s) &&
    Number.isFinite(Date.parse(s)) && new Date(s).toISOString().slice(0,19) === s.slice(0,19);
}
const locationLabel = matches(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/);
function location(x) {
  return fields(x, { schema: s => s === "forgeproof.location-evidence.v1" }, {
    executionHost: h => fields(h, { source: s => s === "OCI_IMDS_V2", region: locationLabel },
      { availabilityDomain: locationLabel }),
    inference: i => fields(i, { source: s => s === "PROVIDER_RESPONSE", provider: s => s === "anthropic",
      geography: s => ["us","global"].includes(s), responseSha256: digest }),
  }) && JSON.stringify(x).length <= 1024;
}

const hosts = { "openai-api": "developers.openai.com", "aws-bedrock": "docs.aws.amazon.com",
  "google-vertex-ai": "docs.cloud.google.com" };
const uri = s => typeof s === "string" && s.length <= 2048 && URL.canParse(s);
function residency(x) {
  fields(x, { servingPlatform: s => typeof s === "string" && Object.hasOwn(hosts,s),
    geographyType: s => ["country","regional-area"].includes(s), geography: matches(/^[A-Z]{2,12}$/),
    routingProfile: s => locationLabel(s) && s.length >= 2 && s.length <= 160 && !/global/i.test(s),
    providerPolicyUrl: uri, configurationSha256: digest, invocationSha256: digest, invokedAt: timestamp });
  const url = new URL(x.providerPolicyUrl);
  return url.protocol === "https:" && !url.username && !url.password && url.hostname === hosts[x.servingPlatform];
}

// Runs only after verification fails, to explain why; it never accepts a receipt.
function receiptFailure(r, origin, trust, expected) {
  try {
    trustedPins(origin, trust);
  } catch {
    return "MISSING_TRUST_PIN";
  }
  if (expected !== undefined) try {
    verifyReceipt(r, origin, trust, r.fileHash);
    return "ARTIFACT_MISMATCH";
  } catch {}
  return "RECEIPT_UNVERIFIED";
}

function authenticate({receipt:r, lifecycle:e}, origin, trust, expected) {
  check(id(r?.id));
  try {
    verifyReceipt(r, origin, trust, expected === undefined ? r.fileHash : expected);
  } catch (error) {
    throw new AuditError(receiptFailure(r, origin, trust, expected), error?.message, error);
  }
  if (e === undefined) return;
  const flag = b => typeof b === "boolean";
  fields(e, { payload: Boolean, evidenceHash: digest, signature: matches(/^[A-Za-z0-9+/]{86}==$/) },
    { publicKey: k => k === r.publicKey, verified: flag, parentsVerified: flag,
      modelAttribution: label, attributionBasis: label });
  const p = e.payload;
  fields(p, {
    version: v => v === "forgeproof-lifeos-lifecycle-v1", receiptId: id, entryHash: digest,
    artifactSha256: digest, stage, observedAt: timestamp,
    project: s => typeof s === "string" && s.length <= 200 &&
      /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/.test(s),
    parents: a => Array.isArray(a) && a.length <= 256 && a.every(link =>
      fields(link, { receiptId: id, entryHash: digest, evidenceHash: digest, stage })),
  }, {
    commitSha: matches(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/),
    actor: a => fields(a, { id: label, kind: s => ["human","service","agent"].includes(s) }),
    model: m => fields(m, { name: label, provider: label }),
    tool: t => fields(t, { name: label }, { version: label }),
    locationEvidence: location, providerResidencyGuarantee: residency, evidenceUri: uri,
  });
  check(p.receiptId === r.id && p.entryHash === r.entryHash && p.artifactSha256 === r.fileHash &&
    sha(canonical(p)) === e.evidenceHash, "Lifecycle binding failed", "LIFECYCLE_UNVERIFIED");
  const sig = Buffer.from(e.signature,"base64");
  check(sig.toString("base64") === e.signature && verify(null,
    Buffer.from("ForgeProof:LifeOS:lifecycle:v1\n" + e.evidenceHash),
    {key: Buffer.from(r.publicKey,"base64"), format:"der", type:"spki"}, sig), "Invalid lifecycle signature", "LIFECYCLE_UNVERIFIED");
  check(!p.providerResidencyGuarantee || (p.stage === "source-write" && p.model));
  const types = p.parents.map(l => l.stage).sort();
  check(new Set(p.parents.map(l => l.receiptId)).size === types.length);
  if (p.stage === "commit") check(p.commitSha && types.length && types.every(t => t === "source-write"));
  else check(types.join(",") === { "source-write":"", build:"commit", deployment:"build", rollback:"build,deployment" }[p.stage]);
  return p;
}

// Operational labels are placeholders except as actors or tools (see identity) and in country fields, where 'CI' is Côte d’Ivoire.
const placeholder = (s, country = false) => !isKnown(s, country) ||
  (!country && /^(?:ci|github[- ]actions|github-push)$/i.test(s.trim()));
const presentable = s => /^[a-z0-9][a-z0-9._ /:+-]{0,199}$/i.test(s) &&
  !looksLikeCredential(s) && !/:\/\/|[a-z0-9_-]{40}/i.test(s);
function visible(s, country = false) {
  return !placeholder(s, country) && presentable(s) ? s : null;
}
// Actors and tools may be CI operations; the bot login is the only bracketed label allowed.
function identity(s) {
  return isStated(s) && (s === "github-actions[bot]" || presentable(s)) ? s : null;
}
function identityStatus(s) {
  return s === undefined ? "unknown" : !isStated(s) ? "placeholder" : identity(s) ? "recorded" : "redacted";
}
function status(s, kind = "recorded", country = false) {
  return s === undefined ? "unknown" : placeholder(s, country) ? "placeholder" : visible(s, country) ? kind : "redacted";
}

function report(r,p,count,artifactChecked) {
  const conflicts = [];
  const m = p?.model;
  const mismatch = m && (m.name !== r.modelName || m.provider !== r.modelProvider);
  if (mismatch) conflicts.push("model-declaration");
  const model = m && !mismatch && visible(m.name) && visible(m.provider)
    ? { name:m.name, provider:m.provider } : null;
  const { executionHost, inference } = p?.locationEvidence ?? {};
  const policy = p?.providerResidencyGuarantee;
  const countryPolicy = policy?.geographyType === "country";
  const responseConflict = inference && model && model.provider.toLowerCase() !== inference.provider;
  if (responseConflict) conflicts.push("inference-provider");
  const policyConflict = policy?.servingPlatform === "openai-api" && model && model.provider.toLowerCase() !== "openai";
  if (policyConflict) conflicts.push("residency-provider");
  const actor = p?.actor?.kind === "human" ? null : identity(p?.actor?.id);
  const snapshot = typeof r.filePath === "string" && /(?:^|\/)lifeos\/(?:task-snapshot|source-manifest)|lifeos-source-manifest\.json/i.test(r.filePath);
  return {
    success:true, receiptId:r.id, entryHash:r.entryHash, artifactSha256:r.fileHash.replace(/^sha256:/,""),
    artifactChecked, ancestorCount:count, stage:p?.stage ?? null, project:visible(p?.project),
    actor, actorKind:p?.actor?.kind ?? null, tool:identity(p?.tool?.name), model,
    declarations:{ name:visible(r.modelName), provider:visible(r.modelProvider), country:visible(r.countryOfOrigin, true) },
    executionHost:visible(executionHost?.region),
    inference:model && inference && !responseConflict ? {provider:inference.provider, geography:inference.geography} : null,
    providerGeography:model && policy && !policyConflict ? visible(policy.geography, countryPolicy) : null,
    conflicts,
    facts:{
      receipt:"verified", lifecycle:p ? "verified" : "absent", receiptId:p ? "bound" : "unverified",
      artifact:artifactChecked ? "digest-match" : "unchecked", path:"unverified",
      snapshot:snapshot ? "unsigned-path-hint" : "unknown",
      declaredModel:status(r.modelName,"declared"), declaredProvider:status(r.modelProvider,"declared"),
      country:status(r.countryOfOrigin,"declared",true), actor:p?.actor?.kind === "human" ? "redacted" : identityStatus(p?.actor?.id),
      tool:identityStatus(p?.tool?.name), project:status(p?.project),
      model:mismatch ? "conflict" : model ? "recorded" : !m ? "unknown" :
        placeholder(m.name) || placeholder(m.provider) ? "placeholder" : "redacted",
      executionHost:status(executionHost?.region,"recorder-host-claim"),
      inference:responseConflict ? "conflict" : model && inference ? "provider-response-claim" : "unknown",
      // A signed but unassigned country code stays verifiable; it is just never presented as a claim.
      providerGeography:policyConflict ? "conflict" :
        !model || !policy || (countryPolicy && !isKnown(policy.geography,true)) ? "unknown" :
        status(policy.geography,"policy-claim",countryPolicy),
      individualAuthorship:"unknown", rawToolContent:"unverified", operationOutcome:"unknown",
    },
  };
}

export function verifyEvidence(input) {
  validateData(input);
  const {receipt, lifecycle, trust, origin, artifactSha256, parents = []} = input;
  check(Array.isArray(parents) && parents.length < maxNodes);
  const root = authenticate(input, origin, trust, artifactSha256);
  const nodes = new Map();
  const hashes = new Set([receipt.entryHash]);
  for (const pair of parents) {
    fields(pair, {receipt:Boolean, lifecycle:Boolean});
    const p = authenticate(pair, origin, trust);
    check(p.receiptId !== receipt.id && !nodes.has(p.receiptId) && !hashes.has(p.entryHash));
    hashes.add(p.entryHash);
    nodes.set(p.receiptId, pair.lifecycle);
  }
  const visited = new Set();
  function visit(p) {
    // Valid stage edges strictly decrease, so no cycle can pass.
    for (const link of p.parents) {
      const e = nodes.get(link.receiptId);
      const q = e?.payload;
      check(q && q.project === p.project && q.stage === link.stage &&
        q.entryHash === link.entryHash && e.evidenceHash === link.evidenceHash, "Invalid parent commitment", "PARENT_MISMATCH");
      if (p.stage === "build" && p.commitSha) check(q.commitSha === p.commitSha);
      if (q.stage === "build") check(q.artifactSha256 === p.artifactSha256);
      if (!visited.has(q.receiptId)) {
        visited.add(q.receiptId);
        visit(q);
      }
    }
  }
  if (lifecycle) visit(root);
  check(visited.size === nodes.size, "Extraneous parent", "PARENT_MISMATCH");
  return report(receipt, root, parents.length, artifactSha256 !== undefined);
}

const MiB = 1024 * 1024;
async function readDocument(stream, limit, budget = {remaining:limit}) {
  const chunks = [];
  for await (const chunk of stream) {
    limit -= chunk.length;
    budget.remaining -= chunk.length;
    check(limit >= 0 && budget.remaining >= 0);
    chunks.push(chunk);
  }
  return parseDocument(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks)), "audit");
}

async function local(openFile, path, limit, artifact = false) {
  const file = await openFile(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    check(stat.isFile() && stat.size <= limit);
    const stream = file.createReadStream({autoClose:false});
    if (!artifact) return await readDocument(stream,limit);
    const hash = createHash("sha256");
    for await (const chunk of stream) {
      limit -= chunk.length;
      check(limit >= 0);
      hash.update(chunk);
    }
    return hash.digest("hex");
  } finally {
    await file.close();
  }
}

const windowMs = 15 * 60_000;
function retryDelay(header) {
  const value = header?.trim();
  if (!value) return windowMs;
  const ms = /^\d+$/.test(value) ? Number(value) * 1000 :
    value.endsWith("GMT") ? Date.parse(value) - Date.now() : NaN;
  return Number.isNaN(ms) ? windowMs : Math.max(1000, Math.min(ms, windowMs));
}

async function lookup(request, input, origin, trust, sleep, now) {
  check(/^[1-9]\d{0,15}$/.test(input) && id(Number(input)), undefined, "USAGE");
  const budget = { remaining:16*MiB };
  const deadline = now() + 75 * 60_000;
  let waits = 0;
  async function get(path, optional = false) {
    let response;
    for (;;) {
      const remaining = Math.floor(deadline - now());
      check(remaining > 0, "Lookup timed out", "LOOKUP_TIMEOUT");
      response = await tagged("LOOKUP_UNAVAILABLE", () => request(origin + path, {method:"GET", credentials:"omit", redirect:"error",
        referrerPolicy:"no-referrer", signal:AbortSignal.timeout(Math.min(60_000, remaining)) }));
      check(!response.redirected && (!response.url || response.url === origin + path), undefined, "LOOKUP_RESPONSE_INVALID");
      if (response.status !== 429) break;
      await response.body?.cancel();
      const ms = retryDelay(response.headers?.get("Retry-After"));
      check(waits < 4 && now() + ms < deadline, "Lookup rate limit exceeded", "LOOKUP_RATE_LIMITED");
      waits++;
      await sleep(ms);
    }
    if (response.status !== 200 && !(optional && response.status === 404)) {
      await response.body?.cancel();
      throw new AuditError(response.status === 404 ? "EVIDENCE_NOT_FOUND" :
        response.status === 422 && path.endsWith("/lifecycle") ? "LIFECYCLE_UNVERIFIED" : "LOOKUP_FAILED", "Lookup failed");
    }
    const value = await tagged("LOOKUP_RESPONSE_INVALID", () => readDocument(response.body, MiB, budget));
    check(now() < deadline, "Lookup timed out", "LOOKUP_TIMEOUT");
    if (response.status === 404) {
      fields(value, {message:m => m === "No signed lifecycle evidence"});
      return;
    }
    return value;
  }
  const queue = new Set([Number(input)]);
  const pairs = [];
  for (const n of queue) {
    const receipt = await get("/api/lookup?q=" + n);
    check(receipt?.id === n);
    const lifecycle = await get("/api/verify/entry/" + n + "/lifecycle", !pairs.length);
    const pair = lifecycle === undefined ? {receipt} : {receipt,lifecycle};
    const p = authenticate(pair, origin, trust);
    pairs.push(pair);
    for (const link of p?.parents ?? []) queue.add(link.receiptId);
    check(queue.size <= maxNodes);
  }
  return {...pairs[0], parents:pairs.slice(1)};
}

export async function runAudit(args, {openFile = open, request = fetch, sleep = delay, now = () => performance.now()} = {}) {
  check(args.length === 4 || args.length === 5, undefined, "USAGE");
  const [mode,input,origin,path,file] = args;
  check(mode === "offline" || mode === "lookup", undefined, "USAGE");
  const trust = await tagged("TRUST_FILE_INVALID", () => local(openFile, path,MiB));
  await tagged("MISSING_TRUST_PIN", () => trustedPins(origin,trust));
  const evidence = mode === "lookup" ? await lookup(request, input,origin,trust,sleep,now) :
    await tagged("EVIDENCE_FILE_INVALID", () => local(openFile, input,16*MiB));
  fields(evidence,{receipt:Boolean},{lifecycle:Boolean,parents:Array.isArray});
  const options = { ...evidence, origin, trust };
  if (file !== undefined) options.artifactSha256 =
    await tagged("ARTIFACT_UNREADABLE", () => local(openFile, file,1024*MiB,true));
  return verifyEvidence(options);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    console.log(JSON.stringify(await runAudit(process.argv.slice(2))));
  } catch (e) {
    console.log(JSON.stringify({success:false,error:"Evidence audit failed",code:diagnosticCode(e)}));
    process.exitCode = 1;
  }
}
