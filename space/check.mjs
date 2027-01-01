import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { chromium } from "playwright";

// The original is available in the monorepo. Public clones include only index.html.
const source = new URL("../../client/public/first-proof.html", import.meta.url);
const copy = new URL("./index.html", import.meta.url);
assert(process.env.BROWSER, "Set BROWSER to a Chromium executable path");
if (existsSync(source)) assert(readFileSync(copy).equals(readFileSync(source)), "index.html differs from first-proof.html");

const browser = await chromium.launch({ executablePath: process.env.BROWSER });
try {
  for (const width of [320, 390, 1366]) {
    const context = await browser.newContext({ viewport: { width, height: 844 }, offline: true, acceptDownloads: true });
    const page = await context.newPage();
    const problems = [];
    page.on("pageerror", (e) => problems.push(e.message));
    page.on("request", (r) => {
      if (/^(https?|wss?):/.test(r.url())) problems.push(`network request: ${r.url()}`);
    });
    await page.goto(copy.href);
    assert.match(await page.title(), /FCT-ForgeProof/);
    assert.doesNotMatch(await page.innerText("body"), /prototype/i);
    assert(await page.locator('footer a[href="https://forgeproof.flyingcloudtech.com/lookup?q=1017"]').count(), "footer lookup link missing");

    const fits = async () => {
      const w = await page.evaluate(() => document.documentElement.scrollWidth);
      assert(w <= width, `overflow at ${width}px: ${w}px`);
    };
    await fits();
    for (const state of ["match", "mismatch", "match"]) {
      await page.click("#run");
      await page.waitForSelector(`body[data-state="${state}"]`);
      assert.match(await page.innerText("#file"), state === "match" ? /Matches/i : /Mismatch/i);
      assert.match(await page.innerText("#sigs"), /\b10 valid/i);
      assert.match(await page.innerText("#links"), /\b4 valid/i);
      await fits();
    }
    const [download] = await Promise.all([page.waitForEvent("download"), page.click("#export")]);
    const data = JSON.parse(readFileSync(await download.path(), "utf8"));
    assert(data && typeof data === "object", "export is not a JSON object");
    assert.deepEqual(problems, []);
    await context.close();
    console.log(`ok ${width}px`);
  }
} finally {
  await browser.close();
}
