import { describe, it, expect, afterEach } from "vitest";
import { sanitize, sanitizeSync, DEFAULT_MAX_INPUT_LENGTH, DEFAULT_MAX_MARKUP_COUNT, DEFAULT_MAX_ATTRIBUTES_PER_TAG } from "../../src/sanitize/index.js";
import { sanitizeToFragment, sanitizeToFragmentSync, preloadSanitizer } from "../../src/index.js";
import { registerSafeFragment } from "../../src/render/register.js";
import { hasNativeSanitizer } from "../../src/sanitize/capabilities.js";
import { getProfile } from "../../src/policy/registry.js";
import type { SafeFragmentElement } from "../../src/render/element-types.js";

const live: HTMLElement[] = [];
afterEach(() => {
  while (live.length) live.pop()!.remove();
});

describe("maxInputLength", () => {
  it("defaults to 1,000,000 UTF-16 code units; one more is rejected with SOURCE_TOO_LARGE", async () => {
    expect(DEFAULT_MAX_INPUT_LENGTH).toBe(1_000_000);
    const profile = getProfile("plain-text-v1")!;
    await expect(sanitize(document, "a".repeat(DEFAULT_MAX_INPUT_LENGTH), profile)).resolves.toBeTruthy();
    await expect(sanitize(document, "a".repeat(DEFAULT_MAX_INPUT_LENGTH + 1), profile)).rejects.toMatchObject({
      code: "SOURCE_TOO_LARGE",
      details: { length: DEFAULT_MAX_INPUT_LENGTH + 1, limit: DEFAULT_MAX_INPUT_LENGTH },
    });
  });

  it("applies to HTML profiles too, before any parsing, and is configurable per call", async () => {
    await expect(sanitizeToFragment("<p>x</p>".repeat(50), { profile: "article-v1", maxInputLength: 100 })).rejects.toMatchObject({ code: "SOURCE_TOO_LARGE" });
    await expect(sanitizeToFragment("<p>x</p>".repeat(50), { profile: "article-v1", maxInputLength: 1000 })).resolves.toBeTruthy();
  });

  it("<safe-fragment> rejects an oversized .html with SOURCE_TOO_LARGE, using registerSafeFragment({ maxInputLength }), and clears stale content", async () => {
    registerSafeFragment({ tagName: "sf-limit", maxInputLength: 200 });
    const el = document.createElement("sf-limit") as SafeFragmentElement;
    el.setAttribute("profile", "article-v1");
    el.setAttribute("render-mode", "manual");
    document.body.appendChild(el);
    live.push(el);
    el.html = "<p>small</p>";
    expect((await el.render()).status).toBe("rendered");
    el.html = "<p>x</p>".repeat(100);
    const result = await el.render();
    expect(result.status).toBe("rejected");
    expect(result.error?.code).toBe("SOURCE_TOO_LARGE");
    expect(el.getRenderedRoot()!.textContent).toBe("");
  });

  it("outputLength is a cheap approximation of the serialized size, not a serialization", async () => {
    const { report } = await sanitizeToFragment('<p id="a">hello <b>world</b></p>', { profile: "article-v1" });
    expect(report.outputLength).toBeGreaterThan(10);
    expect(report.outputLength).toBeLessThan(80);
  });
});

// The assertions are on the rejection, never on elapsed time: `npm run bench` has the timings (safe-fragment#5).
describe("maxMarkupCount", () => {
  const profile = getProfile("article-v1")!;
  const engines = hasNativeSanitizer(document) ? (["native", "dompurify"] as const) : (["dompurify"] as const);

  it("defaults to 6,500", () => {
    expect(DEFAULT_MAX_MARKUP_COUNT).toBe(6_500);
  });

  for (const forceEngine of engines) {
    it(`${forceEngine}: accepts the default number of "<" and rejects one more with SOURCE_TOO_LARGE, async and sync`, async () => {
      const atLimit = "<br>".repeat(DEFAULT_MAX_MARKUP_COUNT);
      const over = {
        code: "SOURCE_TOO_LARGE",
        details: { markupCount: DEFAULT_MAX_MARKUP_COUNT + 1, limit: DEFAULT_MAX_MARKUP_COUNT },
      };
      const { fragment } = await sanitize(document, atLimit, profile, { forceEngine });
      expect(fragment.childNodes.length).toBe(DEFAULT_MAX_MARKUP_COUNT);
      await expect(sanitize(document, atLimit + "<br>", profile, { forceEngine })).rejects.toMatchObject(over);
      // The async call above left this engine ready.
      expect(sanitizeSync(document, "<br>", profile, { forceEngine }).fragment.childNodes.length).toBe(1);
      expect(() => sanitizeSync(document, atLimit + "<br>", profile, { forceEngine })).toThrow(expect.objectContaining(over));
    });
  }

  it("rejects before an engine is loaded or runs", async () => {
    let loaded = false;
    const loadDOMPurify = async () => {
      loaded = true;
      throw new Error("must not be called");
    };
    await expect(sanitize(document, "<b><i>", profile, { forceEngine: "dompurify", loadDOMPurify, maxMarkupCount: 1 })).rejects.toMatchObject({
      code: "SOURCE_TOO_LARGE",
    });
    expect(loaded).toBe(false);
  });

  it("counts every kind of markup, removed or kept, and is configurable per call", async () => {
    const three = ["<p>x</p><br>", "<!--a--><!--b--><!--c-->", "<blink>".repeat(3), "a < b < c < d", "<object></object><embed>"];
    await preloadSanitizer();
    for (const html of three) {
      const details = { markupCount: 3, limit: 2 };
      await expect(sanitizeToFragment(html, { profile: "article-v1", maxMarkupCount: 2 })).rejects.toMatchObject({ code: "SOURCE_TOO_LARGE", details });
      expect(() => sanitizeToFragmentSync(html, { profile: "article-v1", maxMarkupCount: 2 })).toThrow(expect.objectContaining({ details }));
      await expect(sanitizeToFragment(html, { profile: "article-v1", maxMarkupCount: 3 })).resolves.toBeTruthy();
    }
    await expect(sanitizeToFragment("<br>".repeat(DEFAULT_MAX_MARKUP_COUNT + 1), { profile: "article-v1", maxMarkupCount: Infinity })).resolves.toBeTruthy();
  });

  it("leaves long text without markup alone, and does not apply to plain-text-v1, which parses nothing", async () => {
    await expect(sanitizeToFragment("word ".repeat(150_000), { profile: "article-v1" })).resolves.toBeTruthy();
    const text = "<".repeat(DEFAULT_MAX_MARKUP_COUNT + 1);
    const { fragment } = await sanitizeToFragment(text, { profile: "plain-text-v1" });
    expect(fragment.textContent).toBe(text);
  });

  it("<safe-fragment> rejects too much markup, using registerSafeFragment({ maxMarkupCount }), and clears stale content", async () => {
    registerSafeFragment({ tagName: "sf-markup-limit", maxMarkupCount: 4 });
    const el = document.createElement("sf-markup-limit") as SafeFragmentElement;
    el.setAttribute("profile", "article-v1");
    el.setAttribute("render-mode", "manual");
    document.body.appendChild(el);
    live.push(el);
    el.html = "<p>a</p><p>b</p>";
    expect((await el.render()).status).toBe("rendered");
    el.html = "<p>a</p><p>b</p><br>";
    const result = await el.render();
    expect(result.status).toBe("rejected");
    expect(result.error).toMatchObject({ code: "SOURCE_TOO_LARGE", details: { markupCount: 5, limit: 4 } });
    expect(el.getRenderedRoot()!.textContent).toBe("");
  });
});

// As above: the assertions are on the rejection, never on elapsed time.
describe("maxAttributesPerTag", () => {
  const profile = getProfile("article-v1")!;
  const engines = hasNativeSanitizer(document) ? (["native", "dompurify"] as const) : (["dompurify"] as const);
  const attributes = (count: number) => Array.from({ length: count }, (_, i) => ` a${i}="x"`).join("");

  it("defaults to 250", () => {
    expect(DEFAULT_MAX_ATTRIBUTES_PER_TAG).toBe(250);
  });

  for (const forceEngine of engines) {
    it(`${forceEngine}: accepts the default number of attributes and rejects one more with SOURCE_TOO_LARGE, async and sync`, async () => {
      const over = {
        code: "SOURCE_TOO_LARGE",
        details: { attributeCount: DEFAULT_MAX_ATTRIBUTES_PER_TAG + 1, limit: DEFAULT_MAX_ATTRIBUTES_PER_TAG },
      };
      const atLimit = `<p${attributes(DEFAULT_MAX_ATTRIBUTES_PER_TAG)}>x</p>`;
      const tooMany = `<p>x</p><p${attributes(DEFAULT_MAX_ATTRIBUTES_PER_TAG + 1)}>x</p>`;
      expect((await sanitize(document, atLimit.repeat(3), profile, { forceEngine })).fragment.textContent).toBe("xxx");
      await expect(sanitize(document, tooMany, profile, { forceEngine })).rejects.toMatchObject(over);
      expect(() => sanitizeSync(document, tooMany, profile, { forceEngine })).toThrow(expect.objectContaining(over));
    });
  }

  it("is configurable per call, Infinity turns it off, and plain-text-v1 is exempt", async () => {
    await preloadSanitizer();
    const html = `<p${attributes(300)}>x</p>`;
    for (const maxAttributesPerTag of [300, Infinity]) {
      await expect(sanitizeToFragment(html, { profile: "article-v1", maxAttributesPerTag })).resolves.toBeTruthy();
      expect(sanitizeToFragmentSync(html, { profile: "article-v1", maxAttributesPerTag }).fragment.textContent).toBe("x");
    }
    const details = { attributeCount: 300, limit: 299 };
    await expect(sanitizeToFragment(html, { profile: "article-v1", maxAttributesPerTag: 299 })).rejects.toMatchObject({ details });
    expect(() => sanitizeToFragmentSync(html, { profile: "article-v1", maxAttributesPerTag: 299 })).toThrow(expect.objectContaining({ details }));
    expect((await sanitizeToFragment(html, { profile: "plain-text-v1" })).fragment.textContent).toBe(html);
  });

  it("<safe-fragment> uses registerSafeFragment({ maxAttributesPerTag })", async () => {
    registerSafeFragment({ tagName: "sf-attribute-limit", maxAttributesPerTag: 2 });
    const el = document.createElement("sf-attribute-limit") as SafeFragmentElement;
    el.setAttribute("profile", "article-v1");
    el.setAttribute("render-mode", "manual");
    document.body.appendChild(el);
    live.push(el);
    el.html = '<p title="a" lang="en">a</p>';
    expect((await el.render()).status).toBe("rendered");
    el.html = '<p title="a" lang="en" dir="ltr">a</p>';
    const result = await el.render();
    expect(result.status).toBe("rejected");
    expect(result.error).toMatchObject({ code: "SOURCE_TOO_LARGE", details: { attributeCount: 3, limit: 2 } });
    expect(el.getRenderedRoot()!.textContent).toBe("");
  });
});

// As above. These inputs have few tags and few characters; `test/unit/parse-count.test.ts` has the counting itself.
describe("markup that the parser multiplies", () => {
  const profile = getProfile("article-v1")!;
  const engines = hasNativeSanitizer(document) ? (["native", "dompurify"] as const) : (["dompurify"] as const);
  const tags = (count: number, tag: (i: number) => string) => Array.from({ length: count }, (_, i) => tag(i)).join("");
  const attributes = (count: number, prefix: string) => tags(count, (i) => ` ${prefix}${i}`);
  const tooMany: Array<[string, string]> = [
    ["reopened in paragraphs", `<p>${tags(200, (i) => `<b a${i}>`)}${"<p>x".repeat(200)}`],
    ["reopened next to table rows", `<table>${tags(200, (i) => `<font size=${i}>`)}${"x<tr>".repeat(200)}`],
    ["reopened with many attributes", `<p><b${attributes(200, "a")}>${"<p>x".repeat(1_500)}`],
    ["reopened with a long value", `<p><a href="https://example.com/${"x".repeat(20_000)}">${"<p>x".repeat(1_000)}`],
    [
      "reopened in CDATA that is not CDATA",
      `<math><annotation-xml encoding="text&#47;html"><x-y><![CDATA[><p>${tags(200, (i) => `<b a${i}>`)}${"<p>x".repeat(200)}]]>`,
    ],
    ["reopened after dropped text", `<p>${tags(200, (i) => `<b a${i}>`)}</p>\0${"<p>x</p>".repeat(200)}`],
    ["reopened after <pre> and a newline", `<p>${tags(200, (i) => `<b a${i}>`)}</p><pre>\n${"<p>x</p>".repeat(200)}`],
    ["an option copied many times", `<select>${"<selectedcontent></selectedcontent>".repeat(200)}<option selected>${"<i>x</i>".repeat(200)}</option></select>`],
    ["a selected option in a selected option", "<select><selectedcontent></selectedcontent><option selected><div><option selected>"],
    ["elements nested very deep", "<picture><img>".repeat(800)],
    ["many open formatting elements", tags(1_000, (i) => `<b${attributes(60, "a")} id=${i}>`)],
  ];

  for (const forceEngine of engines) {
    for (const [name, html] of tooMany) {
      it(`${forceEngine}: rejects ${name} with SOURCE_TOO_LARGE, async and sync`, async () => {
        await preloadSanitizer();
        expect(html.split("<").length).toBeLessThan(DEFAULT_MAX_MARKUP_COUNT / 4);
        const error = { code: "SOURCE_TOO_LARGE", details: { elementCount: expect.any(Number) as number, limit: DEFAULT_MAX_MARKUP_COUNT } };
        await expect(sanitize(document, html, profile, { forceEngine })).rejects.toMatchObject(error);
        expect(() => sanitizeSync(document, html, profile, { forceEngine })).toThrow(expect.objectContaining(error));
      });
    }

    it(`${forceEngine}: rejects attributes spread over repeated root tags`, async () => {
      const html = tags(10, (i) => `<html${attributes(30, `a${i}-`)}>`);
      await expect(sanitize(document, html, profile, { forceEngine })).rejects.toMatchObject({ details: { attributeCount: 300 } });
    });

    it(`${forceEngine}: accepts pages with unclosed formatting tags, inline scripts and SVG`, async () => {
      const page = [
        `<html lang="en"><head><title>x</title><style>a > b {}</style><script>${"for (let i=0;i<n && a [ i ] ;i++) { b ; c ; d } ".repeat(200)}</script></head><body class="x">`,
        `<font face="Arial" size="2"><b>`,
        "<p>para <i>one<p>two <a href='/x'>three<br>".repeat(300),
        `<table>${"<tr><td><font color=red><b>cell<td>cell".repeat(200)}</table>`,
        `<select><button><selectedcontent></selectedcontent></button>${"<option><b>x</b> y</option>".repeat(50)}</select>`,
        "<pre>\nx &amp; <b>y</b></pre>".repeat(20),
        '<svg viewBox="0 0 1 1"><title>x</title><path d="M0 0"/></svg>'.repeat(50),
        "<strong><div><p>card</p></div></strong>".repeat(100),
      ].join("\n");
      expect((await sanitize(document, page, profile, { forceEngine })).fragment.textContent).toContain("card");
    });
  }

  it("follows maxMarkupCount, and Infinity turns it off", async () => {
    const html = `<p><b><i>${"<p>x".repeat(10)}`; // 11 paragraphs, and both formatting elements in each
    await expect(sanitizeToFragment(html, { profile: "article-v1", maxMarkupCount: 32 })).rejects.toMatchObject({ details: { limit: 32 } });
    for (const maxMarkupCount of [40, Infinity]) await expect(sanitizeToFragment(html, { profile: "article-v1", maxMarkupCount })).resolves.toBeTruthy();
  });
});
