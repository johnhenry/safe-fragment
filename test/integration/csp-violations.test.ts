import { describe, it, expect, afterEach } from "vitest";
import createDOMPurify from "dompurify";
import { sanitize, sanitizeSync } from "../../src/sanitize/index.js";
import { sanitizeToFragment } from "../../src/sanitize/public.js";
import { hasNativeSanitizer } from "../../src/sanitize/capabilities.js";
import { getProfile } from "../../src/policy/registry.js";
import type { DOMPurifyFactory } from "../../src/sanitize/dompurify.js";
import { watchViolationsEverywhere, type ViolationWatch } from "../helpers/csp.js";

// safe-fragment#13: parsing untrusted input must not report CSP violations
// (style-src-attr, style-src-elem, base-uri, img-src, ...).
//
// ADR 0013: the attached about:blank iframe of ADR 0012 inherits the page's CSP and only moved those reports to its own
// document (still a console error and a report-uri/report-to report). On Chromium the realm iframe is now removed right
// after it is made; documents of a detached window have no execution context and report nothing. The watcher below
// listens on the page and on every iframe inserted into it.
//
// Measured (Chromium 14x): Chromium's own HTML parser checks the page's CSP while it parses, in EVERY document
// that shares the page's execution context (the live document, createHTMLDocument, new Document(), a template's
// content document, DOMParser documents, XML documents, shadow roots, Document.parseHTML, setHTML on a template,
// a shadow root or an SVG element: twelve contexts, all report `style-src-attr` for a `style=` attribute, connected
// or not; `style-src-elem`/`base-uri` are reported when the element is connected to the document being parsed,
// which DOMPurify's DOMParser document does). The one context that reports nothing is the initial document of a
// hidden `about:blank` iframe once it is detached, so the engines parse there (ADR 0012, 0013, `inertRealm: "auto"` on Chromium):
//   * default realm: zero violations in every engine, every profile, every input below;
//   * `inertRealm: "document"` (the page's own inert document): only the irreducible directives, pinned below.
//
// safe-fragment#18: the Chromium 156 line (measured: 156.0.8078.4 and .129) also checks `script-src-attr` when an `on*`
// attribute is SET, in the same twelve contexts (Chromium 153 checked only when a handler was about to run; 159 and
// 162 check at set time in the live document only, as Firefox does). The detached realm reports nothing there
// either. Where no realm iframe can be reached (a sandboxed document with an opaque origin), the page's own inert
// document is all there is, so on that line each `on*` attribute in the input is reported, once per parse.

const frames: HTMLIFrameElement[] = [];
afterEach(() => {
  while (frames.length) frames.pop()!.remove();
});

const POLICY = [
  "default-src 'none'",
  "script-src 'none'",
  "style-src 'none'",
  "style-src-attr 'none'",
  "style-src-elem 'none'",
  "base-uri 'none'",
  "img-src 'none'",
  "media-src 'none'",
  "font-src 'none'",
  "connect-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "form-action 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types dompurify",
].join("; ");

function makeEnforcedFrame(policy = POLICY): Promise<Document> {
  return new Promise((resolve) => {
    const iframe = document.createElement("iframe");
    iframe.srcdoc = `<!doctype html><meta http-equiv="Content-Security-Policy" content="${policy}"><body></body>`;
    iframe.addEventListener("load", () => resolve(iframe.contentDocument!), { once: true });
    document.body.appendChild(iframe);
    frames.push(iframe);
  });
}

// Every document involved: the page AND any iframe inserted into it (the parse realm's). Watching the page alone
// is how the attached realm of ADR 0012 looked clean while it reported every violation from its own document.
const watchViolations = (doc: Document): ViolationWatch => watchViolationsEverywhere(doc);

const factory = createDOMPurify as unknown as DOMPurifyFactory;
interface Fixture {
  html: string;
  /** With `inertRealm: "document"`, Chromium reports `style-src-attr` while PARSING this (all engines). */
  styleAttr?: true;
  /** With `inertRealm: "document"`, Chromium's DOMParser document reports `style-src-elem` (DOMPurify engine only). */
  styleElem?: true;
  /** With `inertRealm: "document"`, Chromium's DOMParser document reports `base-uri` (DOMPurify engine only). */
  base?: true;
  /** With `inertRealm: "document"`, the Chromium 156 line reports `script-src-attr` while PARSING this (all engines, #18). */
  handlerAttr?: true;
}
const INPUTS: Record<string, Fixture> = {
  "style attribute": { html: '<p style="color:red">x</p>', styleAttr: true },
  "style element": { html: "<style>p{color:red}</style><p>x</p>", styleElem: true },
  "base href": { html: '<p>x</p><base href="https://example.com/">', base: true },
  "base target": { html: '<base target="_top"><p>x</p>', base: true },
  "link stylesheet": { html: '<link rel="stylesheet" href="https://example.com/a.css"><p>x</p>' },
  "img src": { html: '<img src="https://example.com/a.png" srcset="https://example.com/b.png 2x"><p>x</p>' },
  "relative img": { html: '<img src="/logout"><p>x</p>' },
  "video poster": { html: '<video poster="https://example.com/p.png" src="https://example.com/v.mp4"></video>' },
  "iframe/object/embed": {
    html: '<iframe src="https://example.com/"></iframe><object data="https://example.com/o"></object><embed src="https://example.com/e">',
  },
  "form action": { html: '<form action="https://example.com/post"><input name=a></form>' },
  "meta refresh": { html: '<meta http-equiv="refresh" content="0;url=https://example.com/">' },
  script: { html: '<script src="https://example.com/a.js"></script><script>alert(1)</script>' },
  "inline handlers": { html: '<img src=x onerror="alert(1)"><svg onload="alert(2)"><style>*{}</style></svg>', styleElem: true, handlerAttr: true },
  "handlers on html, svg and form controls": {
    html: '<p onclick="alert(1)">a</p><svg onload="alert(2)" width="10" height="10"><circle r="4" onclick="alert(3)"/></svg><form><input name="pw" autofocus onfocus="alert(4)"></form><body onload="alert(5)">',
    handlerAttr: true,
  },
  "svg style": { html: '<svg><style>a{fill:red}</style><rect style="fill:red"/></svg>', styleAttr: true, styleElem: true },
  math: { html: '<math><mi style="color:red">x</mi></math><p style="margin:0">y</p>', styleAttr: true },
  benign: { html: "<p>x</p>" },
};

const IS_CHROMIUM = /Chrome\//.test(navigator.userAgent);
// `inertRealm: "iframe"` is not exercised on Firefox: `auto` never uses it there (Firefox never reported), and Firefox replaces an
// iframe's initial about:blank document asynchronously, which is not worth taking on where it buys nothing (ADR 0012).
const IS_FIREFOX = /Firefox\//.test(navigator.userAgent);

/** With `inertRealm: "document"`: the only violations Chromium's own parser is allowed to report for a fixture. */
function permittedInDocumentRealm(engine: "native" | "dompurify", fx: Fixture): Set<string> {
  const ok = new Set<string>();
  if (!IS_CHROMIUM) return ok;
  if (fx.styleAttr) ok.add("style-src-attr");
  if (fx.handlerAttr) ok.add("script-src-attr"); // only the Chromium 156 line reports it (#18)
  if (engine === "dompurify" && fx.styleElem) ok.add("style-src-elem");
  if (engine === "dompurify" && fx.base) ok.add("base-uri");
  return ok;
}

describe("CSP enforced: zero violations while parsing hostile input (safe-fragment#13, ADR 0012, ADR 0013)", () => {
  const ambient = hasNativeSanitizer(document) ? "native" : "dompurify";
  const engines: Array<"native" | "dompurify"> = ["dompurify"];
  if (hasNativeSanitizer(document)) engines.push("native");

  it("control: the watcher sees a violation in an iframe document inserted into the page (the attached-realm blind spot)", async () => {
    const doc = await makeEnforcedFrame();
    const watch = watchViolations(doc);
    const child = doc.createElement("iframe");
    doc.documentElement.appendChild(child); // inherits the page's CSP
    child.contentDocument!.createElement("p").setAttribute("style", "color:red"); // reports in Chromium only, unconnected
    const seen = await watch.stop();
    expect(watch.iframesSeen).toBe(1);
    if (IS_CHROMIUM) expect(seen.some((v) => v.startsWith("style-src-attr@iframe"))).toBe(true);
    child.remove();
  });

  it("the orrery repro: <p style> under style-src 'self', article-v1, default options: zero violations in every document", async () => {
    const doc = await makeEnforcedFrame("style-src 'self'");
    const html = '<p style="color:red">x</p>';
    for (const engine of engines) {
      const watch = watchViolations(doc);
      const r = await sanitize(doc, html, getProfile("article-v1")!, { forceEngine: engine, loadDOMPurify: async () => factory });
      const host = doc.createElement("div");
      doc.body.appendChild(host);
      host.replaceChildren(r.fragment); // adopting the result into the live page is part of a render
      expect(host.innerHTML).toBe("<p>x</p>");
      expect(await watch.stop(), engine).toEqual([]);
    }
    const watch = watchViolations(doc);
    const { fragment } = await sanitizeToFragment(html, { profile: "article-v1", document: doc, loadDOMPurify: async () => factory });
    doc.body.appendChild(fragment);
    expect(await watch.stop()).toEqual([]);
    // Nothing is left in the page on Chromium: the realm iframe was detached right after it was made.
    if (IS_CHROMIUM) expect(doc.querySelectorAll("iframe")).toHaveLength(0);
  });

  // safe-fragment#18. The policy and the notes are the ones of the page the report came from (the Orrery's strict frame),
  // except that the image is a `data:` URL: the results are inserted into the live frame below, and a relative `src`
  // that survives the profile would be a real `img-src` request there (safe-fragment#6), which is not what is measured.
  const HANDLER_POLICY =
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types dompurify";
  const HANDLER_NOTES = [
    '<h3>Q3 planning</h3><p>Big <strong>news</strong>: <a href="https://example.com/news">read more</a> or <a href="javascript:alert(0)">click here</a>.</p>\n' +
      '<img src="data:image/gif;base64,R0lGODlhAQABAAAAACwAAAAAAQABAAA=" alt="tracking pixel" onerror="alert(1)">\n<script>alert(2)</script>\n' +
      '<svg onload="alert(3)" width="10" height="10"><circle r="4"/></svg>\n<p onclick="alert(4)">A paragraph with a click handler.</p>',
    '<form action="https://evil.example/steal"><input name="pw" autofocus onfocus="alert(5)"><button formaction="https://evil.example/steal">Send</button></form><p>Then some <em>harmless</em> text.</p>',
  ];
  const handlerAttributes = (root: ParentNode): string[] =>
    [...root.querySelectorAll("*")].flatMap((el) => [...el.attributes].filter((a) => /^on/i.test(a.name)).map((a) => `${el.localName}[${a.name}]`));

  it("control: this browser reports script-src-attr for an on* attribute set in the live document, or checks it only when the handler would run", async () => {
    const doc = await makeEnforcedFrame(HANDLER_POLICY);
    const watch = watchViolations(doc);
    const p = doc.createElement("p");
    // Under Trusted Types a string is refused here (that is the violation Chromium reports instead); nothing is set either way.
    try {
      p.setAttribute("onclick", "void 0");
    } catch {
      /* refused by Trusted Types */
    }
    doc.body.appendChild(p);
    p.click();
    const seen = await watch.stop();
    expect(seen.length).toBeGreaterThan(0); // the frame's policy is live: an inline handler is a violation in every engine
    expect(
      seen.every((v) => /^(script-src-attr|script-src|require-trusted-types-for)@page /.test(v)),
      seen.join("\n"),
    ).toBe(true);
  });

  it("on* attributes in the input: zero violations in every document, every engine and profile, default options (safe-fragment#18)", async () => {
    const doc = await makeEnforcedFrame(HANDLER_POLICY);
    for (const engine of engines) {
      for (const profileName of ["article-v1", "ui-v1", "email-v1", "plain-text-v1"]) {
        const watch = watchViolations(doc);
        for (const html of HANDLER_NOTES) {
          const opts = { forceEngine: engine, loadDOMPurify: async () => factory } as const;
          for (const r of [await sanitize(doc, html, getProfile(profileName)!, opts), sanitizeSync(doc, html, getProfile(profileName)!, opts)]) {
            expect(handlerAttributes(r.fragment), `${engine} ${profileName}`).toEqual([]);
            const host = doc.createElement("div");
            doc.body.appendChild(host);
            host.replaceChildren(r.fragment); // inserting the result into the live page is part of a render
            expect(handlerAttributes(host), `${engine} ${profileName}`).toEqual([]);
          }
        }
        expect(await watch.stop(), `${engine} ${profileName}`).toEqual([]);
      }
    }
    if (IS_CHROMIUM) expect(doc.querySelectorAll("iframe")).toHaveLength(0);
  });

  it("a document whose realm iframe cannot be reached (an opaque-origin sandbox) parses in its own inert document: same output, nothing left behind, only the pinned reports (safe-fragment#18)", async () => {
    const doc = await makeEnforcedFrame(HANDLER_POLICY);
    const win = doc.defaultView as Window & typeof globalThis;
    // What a sandboxed document without `allow-same-origin` sees: its about:blank child is cross-origin, so
    // `contentDocument` is null. (The test cannot load the library inside such a frame; this is the same branch.)
    const original = Object.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype, "contentDocument")!;
    Object.defineProperty(win.HTMLIFrameElement.prototype, "contentDocument", { configurable: true, get: () => null });
    try {
      for (const engine of engines) {
        // `watchViolationsEverywhere` reads `contentDocument` too; with it null there is no child document to watch, which is the point.
        const watch = watchViolations(doc);
        const opts = { forceEngine: engine, loadDOMPurify: async () => factory } as const;
        const out: string[] = [];
        for (const html of HANDLER_NOTES) {
          const r = await sanitize(doc, html, getProfile("article-v1")!, opts);
          expect(handlerAttributes(r.fragment), engine).toEqual([]);
          expect(r.fragment.ownerDocument).not.toBe(doc);
          const host = doc.createElement("div");
          host.replaceChildren(r.fragment);
          out.push(host.innerHTML);
        }
        expect(out[0], engine).toContain("<p>A paragraph with a click handler.</p>");
        expect(out[1], engine).toContain("<p>Then some <em>harmless</em> text.</p>");
        expect(doc.querySelectorAll("iframe"), engine).toHaveLength(0); // the unusable iframe was removed
        const directives = [...new Set((await watch.stop()).map((v) => v.split(" ")[0]!))];
        // No realm, so this is `inertRealm: "document"`: nothing but what Chromium's parser reports for `on*` (the 156 line only).
        expect(
          directives.filter((d) => !(IS_CHROMIUM && d === "script-src-attr@page")),
          engine,
        ).toEqual([]);
      }
    } finally {
      Object.defineProperty(win.HTMLIFrameElement.prototype, "contentDocument", original);
    }
  });

  it("control: the frame really reports a style attribute once it is connected", async () => {
    const doc = await makeEnforcedFrame();
    const watch = watchViolations(doc);
    const p = doc.createElement("p");
    p.setAttribute("style", "color:red");
    doc.body.appendChild(p);
    expect((await watch.stop()).length).toBeGreaterThan(0);
  });

  for (const realmMode of ["auto", "iframe", "document"] as const) {
    for (const engine of engines) {
      for (const profileName of ["article-v1", "ui-v1", "email-v1"]) {
        const skipped = realmMode === "iframe" && IS_FIREFOX;
        it.skipIf(skipped)(
          `inertRealm ${realmMode}, engine: ${engine}, profile: ${profileName}${skipped ? " [SKIPPED on Firefox: the iframe realm is not used there]" : ""}`,
          async () => {
            const doc = await makeEnforcedFrame();
            const profile = getProfile(profileName)!;
            const offenders: Record<string, string[]> = {};
            for (const [name, fx] of Object.entries(INPUTS)) {
              const watch = watchViolations(doc);
              const opts = { forceEngine: engine, loadDOMPurify: async () => factory, inertRealm: realmMode } as const;
              const results = [await sanitize(doc, fx.html, profile, opts), sanitizeSync(doc, fx.html, profile, opts)];
              if (engine === ambient)
                await sanitizeToFragment(fx.html, { profile: profileName, document: doc, loadDOMPurify: async () => factory, inertRealm: realmMode });
              // the parse never touches the live tree: no node of the result is connected, none belongs to the live document
              for (const r of results) {
                expect(r.fragment.ownerDocument).not.toBe(doc);
                expect([...r.fragment.querySelectorAll("*")].some((e) => e.isConnected)).toBe(false);
              }
              const allowed = realmMode === "document" ? permittedInDocumentRealm(engine, fx) : new Set<string>();
              const seen = [...new Set((await watch.stop()).map((v) => v.split(" ")[0]!.replace(/@page$/, "")))].filter((d) => !allowed.has(d));
              if (seen.length) offenders[name] = seen;
            }
            expect(offenders).toEqual({});
          },
        );
      }
    }
  }

  it.skipIf(!IS_CHROMIUM)("Chromium: one realm per document, made once and detached at once; nothing is left in the page (ADR 0013)", async () => {
    const doc = await makeEnforcedFrame();
    const profile = getProfile("article-v1")!;
    const watch = watchViolations(doc);
    for (const engine of engines) {
      const opts = { forceEngine: engine, loadDOMPurify: async () => factory, inertRealm: "iframe" } as const;
      await sanitize(doc, '<p style="x">a</p>', profile, opts);
      const again = await sanitize(doc, '<p style="y">b</p>', profile, opts);
      expect(again.fragment.textContent).toBe("b");
      expect(sanitizeSync(doc, '<p style="z">c</p>', profile, opts).fragment.textContent).toBe("c");
    }
    expect(doc.querySelectorAll("iframe")).toHaveLength(0);
    // DOMPurify needs its window attached while it is created (and its Trusted Types policy registered); the native
    // engine needs no live window, so it reuses that realm: one iframe ever, however many renders and engines.
    expect(watch.iframesSeen).toBe(1);
    expect(await watch.stop()).toEqual([]);
  });

  it.skipIf(IS_CHROMIUM || IS_FIREFOX)(
    `inertRealm: iframe off Chromium keeps one hidden, empty, scriptless frame attached, rebuilt if the host removes it${IS_CHROMIUM ? " [SKIPPED on Chromium: the realm is detached there]" : ""}${IS_FIREFOX ? " [SKIPPED on Firefox: the iframe realm is not used there]" : ""}`,
    async () => {
      const doc = await makeEnforcedFrame();
      const profile = getProfile("article-v1")!;
      const opts = { forceEngine: "dompurify", loadDOMPurify: async () => factory, inertRealm: "iframe" } as const;
      await sanitize(doc, "<p>a</p>", profile, opts);
      await sanitize(doc, "<p>b</p>", profile, opts);
      const frames = doc.querySelectorAll("iframe[data-safe-fragment-realm]");
      if (frames.length === 0) return; // the page does not allow it: the default realm was used, which is the documented fallback
      expect(frames).toHaveLength(1);
      const frame = frames[0] as HTMLIFrameElement;
      expect(frame.hidden).toBe(true);
      expect(frame.hasAttribute("src")).toBe(false);
      expect(frame.parentElement).toBe(doc.documentElement);
      frame.remove(); // an application clearing the page
      const watch = watchViolations(doc);
      const again = await sanitize(doc, '<p style="x">c</p>', profile, opts);
      expect(again.fragment.textContent).toBe("c");
      expect(doc.querySelectorAll("iframe[data-safe-fragment-realm]")).toHaveLength(1);
      expect(await watch.stop()).toEqual([]);
    },
  );

  it("inertRealm: document never adds an iframe", async () => {
    const doc = await makeEnforcedFrame();
    await sanitize(doc, "<p>a</p>", getProfile("article-v1")!, { forceEngine: "native", inertRealm: "document" }).catch(() => undefined);
    expect(doc.querySelectorAll("iframe")).toHaveLength(0);
  });
});
