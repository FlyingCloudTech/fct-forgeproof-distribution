import { pathToFileURL } from "node:url";
import { diagnosticCode, runAudit } from "./audit.mjs";

const retry = "Try later, or audit saved evidence offline.";
const report = "Do not rely on this evidence. Get a fresh copy; if it fails again, tell the operator.";
const help = {
  USAGE: ["Invalid arguments.", "Run: node integrations/doctor.mjs <lookup ID | offline FILE> ORIGIN TRUST_FILE [ARTIFACT]"],
  TRUST_FILE_INVALID: ["Cannot read the trust file.", "Check its path and JSON, or restore your reviewed copy."],
  MISSING_TRUST_PIN: ["The trust file has no usable pin for this origin.",
    "Check the origin. If it is right, get the pin from the operator over a separate trusted channel, never from the receipt."],
  RECEIPT_UNVERIFIED: ["The receipt's key is not pinned, or its hash or signature is invalid.",
    "Do not rely on it or change pins. Confirm the key with the operator over a separate trusted channel."],
  ARTIFACT_MISMATCH: ["The receipt verified, but it covers a different file.",
    "Do not use the file. Check its path and the receipt ID, then get the original again. Leave pins unchanged."],
  ARTIFACT_UNREADABLE: ["Cannot read the artifact.", "Check its path, permissions and size (1 GiB limit)."],
  EVIDENCE_FILE_INVALID: ["Cannot read the evidence file.", "Check its path, or export it again."],
  INVALID_EVIDENCE: ["The evidence is malformed or inconsistent.", report],
  LIFECYCLE_UNVERIFIED: ["The lifecycle record of the receipt or a parent could not be verified.", report],
  PARENT_MISMATCH: ["Parent evidence is missing, extra or mismatched.", report],
  EVIDENCE_NOT_FOUND: ["The origin has no such record.", "Check the receipt ID and origin."],
  LOOKUP_FAILED: ["The origin returned an unexpected status.", retry],
  LOOKUP_UNAVAILABLE: ["Cannot reach the origin.", "Check the network and TLS. Keep TLS checks on."],
  LOOKUP_TIMEOUT: ["The lookup timed out.", retry],
  LOOKUP_RATE_LIMITED: ["The origin is limiting requests.", retry],
  LOOKUP_RESPONSE_INVALID: ["The origin's response was incomplete or malformed.", "Check for a proxy or login page, then retry."],
  UNKNOWN: ["Unrecognized failure.", "Do not rely on this evidence or change pins. Report code UNKNOWN to the maintainer."],
};

export async function diagnose(args, deps) {
  try {
    const { receiptId, artifactChecked, conflicts, facts } = await runAudit(args, deps);
    return { success:true, code:"VERIFIED", summary:`Receipt verified; lifecycle ${facts.lifecycle}.`,
      nextAction:conflicts.length ? "Review the conflicts before relying on declarations." :
        artifactChecked ? "None needed." : "To check a file, add its path as the last argument.",
      receiptId, artifactChecked, conflicts };
  } catch (e) {
    const code = diagnosticCode(e);
    const [summary, nextAction] = help[code];
    return { success:false, error:"Evidence audit failed", code, summary, nextAction };
  }
}

// Stdout is JSON only; the readable version goes to stderr.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const r = await diagnose(process.argv.slice(2));
  console.error(`FCT-ForgeProof Doctor: ${r.code}\n${r.summary}\nNext: ${r.nextAction}`);
  console.log(JSON.stringify(r));
  if (!r.success) process.exitCode = r.code === "USAGE" ? 2 : 1;
}
