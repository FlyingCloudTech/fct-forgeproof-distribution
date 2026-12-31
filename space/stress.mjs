// Offline tamper test for client/public/first-proof.html.
// Usage: BROWSER=/path/to/chromium node distribution/space/stress.mjs
import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const target = new URL('../../client/public/first-proof.html', import.meta.url).href;
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.BROWSER || undefined,
});

try {
  const context = await browser.newContext({ offline: true });
  let networkRequests = 0;
  await context.route(/^https?:/i, route => {
    networkRequests++;
    return route.abort();
  });
  const page = await context.newPage();
  await page.goto(target);

  const result = await page.evaluate(async () => {
    const node = id => document.getElementById(id);
    const valid = r => r.archiveMatches === true && r.signaturesVerified === 10 && r.parentLinksVerified === 4;
    const counts = { baseline: valid(await verify(false)), bytesRejected: 0, bytesRestored: 0, evidence: {} };

    const original = node('bytes').textContent;
    const binary = atob(original);
    const offsets = new Set();
    for (let i = 0; i < 100; i++) {
      const at = Math.floor(i * binary.length / 100);
      const flipped = String.fromCharCode(binary.charCodeAt(at) ^ (i + 1));
      offsets.add(at);
      node('bytes').textContent = btoa(binary.slice(0, at) + flipped + binary.slice(at + 1));
      const changed = await verify(false);
      if (changed.archiveMatches === false && changed.signaturesVerified === 10) counts.bytesRejected++;
      node('bytes').textContent = original;
      if (valid(await verify(false))) counts.bytesRestored++;
    }
    counts.distinctOffsets = offsets.size;

    const flipSignature = part => {
      const raw = atob(part.signature);
      part.signature = btoa(String.fromCharCode(raw.charCodeAt(0) ^ 1) + raw.slice(1));
    };
    const cases = [
      ['missingParent', 'proof', p => { p.parents.shift(); }],
      ['changedReceiptSignature', 'proof', p => flipSignature(p.receipt)],
      ['changedLifecycleSignature', 'proof', p => flipSignature(p.lifecycle)],
      ['missingPublicKey', 'proof', p => { delete p.receipt.publicKey; delete p.lifecycle.publicKey; }],
      ['missingTrustedKey', 'trust', t => { t.instances[originName] = []; }],
    ];
    for (const [name, id, mutate] of cases) {
      const saved = node(id).textContent;
      const data = JSON.parse(saved);
      mutate(data);
      node(id).textContent = JSON.stringify(data);
      let rejected = false;
      try { await verify(false); } catch { rejected = true; }
      node(id).textContent = saved;
      counts.evidence[name] = { rejected, restored: valid(await verify(false)) };
    }
    return counts;
  });

  console.log(JSON.stringify({ ...result, networkRequests }, null, 2));
  assert.equal(result.baseline, true);
  assert.equal(result.distinctOffsets, 100);
  assert.equal(result.bytesRejected, 100);
  assert.equal(result.bytesRestored, 100);
  for (const [name, r] of Object.entries(result.evidence)) {
    assert.ok(r.rejected && r.restored, name);
  }
  assert.equal(networkRequests, 0);
  console.log('PASS');
} finally {
  await browser.close();
}
