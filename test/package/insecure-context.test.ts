import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as playwright from "playwright";

/**
 * safe-fragment#25: `navigator.userAgentData` exists only in secure contexts, so on a plain-HTTP page
 * `inertRealm: "auto"` did not recognize Chromium and the parser's CSP reports (safe-fragment#13) came back. Vitest
 * Browser Mode serves its pages from localhost, which is always a secure context, so this drives Playwright itself:
 * the BUILT package (`npm run build` first) on a page of `http://insecure.test/`, answered by `page.route` (nothing
 * leaves the machine). WebKit is here because the realm must NOT be detached there: its Trusted Types policies stop
 * working in a detached window (ADR 0013), so DOMPurify would fail.
 */
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const purifyPath = resolve(dirname(createRequire(import.meta.url).resolve("dompurify")), "purify.es.mjs");
const BROWSERS = (process.env.SF_BROWSERS ?? "chromium,webkit,firefox")
  .split(",")
  .map((b) => b.trim())
  .filter(Boolean) as Array<"chromium" | "webkit" | "firefox">;

const POLICY =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; base-uri 'none'; require-trusted-types-for 'script'; trusted-types dompurify";
const INPUT = '<p style="color:red" onclick="alert(1)">x</p><style>p{color:red}</style><base href="https://example.com/">';

const files: Record<string, () => { contentType: string; body: string }> = {
  "/": () => ({
    contentType: "text/html",
    body: '<!doctype html><html><head><link rel="icon" href="data:,"><script type="module" src="/page.js"></script></head><body></body></html>',
  }),
  // The empty icon keeps Firefox from requesting /favicon.ico, which the policy would refuse and log.
  // An import map would be an inline script, which the policy refuses: rewrite the one bare specifier instead.
  "/safe-fragment.js": () => ({
    contentType: "text/javascript",
    body: readFileSync(resolve(root, "dist/index.js"), "utf8").replaceAll('import("dompurify")', 'import("/purify.js")'),
  }),
  "/purify.js": () => ({ contentType: "text/javascript", body: readFileSync(purifyPath, "utf8") }),
  "/page.js": () => ({ contentType: "text/javascript", body: 'import * as sf from "/safe-fragment.js"; globalThis.sf = sf;' }),
};

interface PageResult {
  secure: boolean;
  userAgentData: string;
  engines: string[];
  html: string[];
  iframesInserted: number;
  iframesLeft: number;
}

/** Runs in the page: sanitizes with the browser's own engine, then with DOMPurify (as where there is no `setHTML`). */
const inPage = `(async () => {
  const { sanitizeToFragment } = globalThis.sf;
  let iframesInserted = 0;
  const observer = new MutationObserver((records) => {
    for (const r of records) for (const n of r.addedNodes) if (n.localName === "iframe") iframesInserted++;
  });
  observer.observe(document, { childList: true, subtree: true });
  const engines = [], html = [];
  const render = async () => {
    const r = await sanitizeToFragment(${JSON.stringify(INPUT)}, { profile: "article-v1" });
    const host = document.createElement("div");
    document.body.append(host);
    host.replaceChildren(r.fragment);
    engines.push(r.report.engine);
    html.push(host.innerHTML);
  };
  await render();
  delete Element.prototype.setHTML;
  await render();
  await new Promise((done) => setTimeout(done, 150)); // reports and observer records are queued
  return {
    secure: isSecureContext, userAgentData: typeof navigator.userAgentData,
    engines, html, iframesInserted, iframesLeft: document.querySelectorAll("iframe").length,
  };
})()`;

describe("the built package on a page that is not a secure context (safe-fragment#25)", () => {
  for (const name of BROWSERS) {
    it(`${name}: clean output, no CSP report, a parse realm on Chromium only`, { timeout: 60_000 }, async () => {
      const browser = await playwright[name].launch();
      try {
        const page = await browser.newPage();
        const problems: string[] = [];
        // A violation is logged for whichever document it is raised in, the realm iframe's included.
        page.on("console", (m) => {
          if (m.type() === "error" || /content.security.policy|trusted type/i.test(m.text())) problems.push(m.text());
        });
        page.on("pageerror", (e) => problems.push(String(e)));
        await page.route("**/*", (route) => {
          const url = new URL(route.request().url());
          const file = url.origin === "http://insecure.test" ? files[url.pathname] : undefined;
          return file ? route.fulfill({ ...file(), headers: { "Content-Security-Policy": POLICY } }) : route.fulfill({ status: 204 });
        });
        await page.goto("http://insecure.test/");
        await page.waitForFunction("globalThis.sf !== undefined");
        const seen = (await page.evaluate(inPage)) as PageResult;

        expect(seen.secure).toBe(false); // otherwise this tests nothing
        expect(seen.userAgentData).toBe("undefined");
        expect(seen.html).toEqual(["<p>x</p>", "<p>x</p>"]);
        expect(seen.engines[1]).toBe("dompurify");
        expect(problems).toEqual([]);
        expect(seen.iframesLeft).toBe(0);
        // Chromium: one realm for the native engine, one more when DOMPurify needs a live window to be created in.
        expect(seen.iframesInserted).toBe(name === "chromium" ? 2 : 0);

        // Control: the page really reports a parse outside the realm, and this test sees it (Chromium's parser only).
        await page.evaluate(`globalThis.sf.sanitizeToFragment(${JSON.stringify(INPUT)}, { profile: "article-v1", inertRealm: "document" })`);
        await page.waitForTimeout(150);
        expect(problems.length > 0).toBe(name === "chromium");
      } finally {
        await browser.close();
      }
    });
  }
});
