import { describe, it, expect } from "vitest";
import { countParsed } from "../../src/sanitize/parse-count.js";
import { DEFAULT_MAX_ATTRIBUTES_PER_TAG, DEFAULT_MAX_MARKUP_COUNT } from "../../src/sanitize/index.js";
import { makeRng } from "../fuzz/prng.js";
import { BENIGN_CORPUS } from "../fixtures/benign-corpus.js";
import { EMAIL_BENIGN, EMAIL_HOSTILE } from "../fixtures/email-corpus.js";
import { XSS_CORPUS } from "../fixtures/xss-corpus.js";

// The counter has to agree with the parser of the browser the test runs in: never fewer elements than it creates, and
// for ordinary markup not more either. These tests parse raw strings, in inert documents only.
const inert = document.implementation.createHTMLDocument("");

function elementsIn(root: ParentNode): number {
  let count = 0;
  for (const el of root.querySelectorAll("*")) {
    count++;
    if (el instanceof HTMLTemplateElement || el.localName === "template") {
      const { content } = el as HTMLTemplateElement;
      if (content) count += elementsIn(content);
    }
  }
  return count;
}

/** How many elements each way the engines parse makes: `setHTML` and `innerHTML` in a `<div>`, `DOMParser` as DOMPurify calls it. */
function parsed(html: string): number[] {
  const div = inert.createElement("div");
  div.innerHTML = html;
  const page = new DOMParser().parseFromString(`<!DOCTYPE html><xmp></xmp>${html}`, "text/html");
  const counts = [elementsIn(div), elementsIn(page) - 4]; // html, head, body, xmp
  const native = inert.createElement("div") as HTMLElement & { setHTML?: (html: string, options: object) => void };
  if (native.setHTML) {
    native.setHTML(html, { sanitizer: { removeElements: [] } });
    counts.push(elementsIn(native));
  }
  return counts;
}

const elements = (html: string): number => countParsed(html, Infinity).elements;
const many = (count: number, tag: (i: number) => string): string => Array.from({ length: count }, (_, i) => tag(i)).join("");

describe("countParsed: elements", () => {
  const cases: Array<[string, number]> = [
    ["", 0],
    ["a < b, a <3 </ <", 0],
    ["<p>x</p><br><p>y", 3],
    ["<!-- <p> --><!x <p><?y <p></ <p>", 0],
    ["<p title='<p><p>'>x</p>", 1],
    ["<script>if (a<b) x = '<p><p>'</script><p>", 2],
    ["<script><!--<script></script><p></script><p>", 2],
    ["<textarea><p></textarea><title><p></title><style><p></style>", 3],
    ["<table><td>x<td>y</table>", 5],
    // Reopened: in the next paragraph, after each cell, at most three alike.
    ["<p><b>x<p>y<p>z", 6],
    ["<p><b><i>x<p>y", 6],
    ["<p><b><b><b><b><b>x<p>y", 10],
    ["<p><b a=1><b a=2><b a=3><b a=4>x<p>y", 10],
    ["<p><b a=1 c=2><b c=2 a=1><b a=1 c=2><b a=1 c=2>x<p>y", 9],
    // Moved out of a table, and closed again by every row.
    ["<table><b>x<tr>y<tr>z", 7],
    // Not reopened: closed by its own end tag, or in a table cell of its own.
    ["<p><b>x</b><p>y<p>z", 4],
    ["<table><td><b>x<td>y</table>", 6],
    // The adoption agency algorithm.
    ["<b>1<p>2</b>3</p>", 3],
    ["<b><i><p>x</b>y</i>z</p>", 6],
    ["<a>1<a>2<a>3", 3],
    // Foreign content.
    ["<svg><title>x</title><path/><path/></svg><p>x", 5],
    ["<svg><b>x</svg>", 2],
    ["<svg><style><a></a></style></svg>", 3],
    ["<template><b>x</template><p>y", 3],
    ["<svg><foreignObject><div><b>x</foreignObject></svg><p>y", 5],
    ["<math><textPath></textPath><mi>x</mi></math>", 3],
  ];
  for (const [html, expected] of cases) {
    it(`${JSON.stringify(html)}: ${expected}`, () => {
      expect(elements(html)).toBe(expected);
      expect(Math.max(...parsed(html))).toBe(expected);
    });
  }

  it("sees a short input that becomes far more elements than it has tags", () => {
    const shapes = [
      `<p>${many(60, (i) => `<b a${i}>`)}${"<p>x".repeat(60)}`,
      `<div>${many(60, (i) => `<font size=${i}>`)}${"</div><div>x".repeat(60)}`,
      `<table>${many(60, (i) => `<b a${i}>`)}${"x<tr>".repeat(60)}`,
      `<p>${many(60, (i) => `<i a${i}>`)}${"<template>x</template><p>x".repeat(60)}`,
    ];
    for (const html of shapes) {
      const real = Math.max(...parsed(html));
      expect(real).toBeGreaterThan(3_500);
      expect(elements(html)).toBe(real);
      // It stops soon after the limit.
      const { cost } = countParsed(html, 1_000);
      expect(cost).toBeGreaterThan(1_000);
      expect(cost).toBeLessThan(1_200);
    }
  });

  it("does not find a short input too large where it cannot follow every browser", () => {
    // Firefox closes the template in the first, and an element that is not a column group in the second. Chromium and
    // WebKit reopen nothing for the space in the third.
    for (const html of [
      "<table><tbody><template><tr></tbody><td><b>x</table><p>y",
      "<template><template><b><object></template> <col>x<col>x</template><p>y",
      "<div><b>x</div></body> <p>y<p>z",
    ]) {
      const count = elements(html);
      expect(count).toBeGreaterThanOrEqual(Math.max(...parsed(html)));
      expect(count).toBeLessThan(100);
    }
  });

  it("counts the corpora as the browser parses them, and does not find one of them too large", () => {
    const corpora = [...BENIGN_CORPUS, ...EMAIL_BENIGN, ...EMAIL_HOSTILE, ...XSS_CORPUS];
    expect(corpora.length).toBeGreaterThan(50);
    for (const { name, input } of corpora) {
      const count = countParsed(input, Infinity);
      expect(count.elements, name).toBeGreaterThanOrEqual(Math.max(...parsed(input)));
      expect(count.cost, name).toBeLessThan(DEFAULT_MAX_MARKUP_COUNT);
      expect(count.attributes, name).toBeLessThan(DEFAULT_MAX_ATTRIBUTES_PER_TAG);
    }
  });
});

describe("countParsed: random markup", () => {
  const FORMATTING = "a b i u font code nobr s small strong em tt big strike".split(" ");
  const GROUPS = [
    FORMATTING,
    FORMATTING,
    "p div section li ul ol dl dd dt h1 h2 address span button form pre x-y center dialog details ruby rb rt rp rtc".split(" "),
    "table tr td th tbody thead caption colgroup col tfoot".split(" "),
    "svg math foreignObject desc title mi mtext annotation-xml g path mglyph linearGradient".split(" "),
    "select option optgroup hr input textarea".split(" "),
    "template object marquee applet br img".split(" "),
    "script style title textarea xmp noscript iframe noembed noframes body html head frameset".split(" "),
  ];
  const ODD = ["<!--c-->", "<!-- <b> -->", "<![CDATA[<b>]]>", "<?a>", "</>", "<!x>", "< ", "<b a='>'>", "<i a=b/>", "<!-->", "<!--", "-->"];

  const run = (seed: number, runs: number, repeat: number, tail = false): void => {
    const prng = makeRng(seed);
    const pick = <T>(list: readonly T[]): T => list[prng.int(list.length)]!;
    for (let n = 0; n < runs; n++) {
      const groups = [pick(GROUPS), pick(GROUPS), pick(GROUPS)];
      const token = (): string => {
        const name = pick(pick(groups));
        const kind = prng.int(100);
        if (kind < 45)
          return `<${name}${prng.int(3) ? "" : ` a${prng.int(6)}`}${prng.int(20) ? "" : " color=x encoding=text/html type=hidden"}${prng.int(16) ? "" : "/"}>`;
        if (kind < 75) return `</${name}>`;
        return kind < 92 ? pick(["x", " ", "x", "y z"]) : pick(ODD);
      };
      const tokens = (max: number): string => many(1 + prng.int(max), token);
      let html = repeat ? tokens(6).repeat(1 + prng.int(8)) + tokens(6).repeat(1 + prng.int(repeat)) + tokens(6) : tokens(pick([6, 20, 60]));
      if (tail) html += `${many(12, (i) => `<b z${i}>`)}${`<${pick(["p", "div", "tr", "td", "li"])}>x`.repeat(12)}`;
      const count = elements(html);
      const real = Math.max(...parsed(html));
      if (count < real) expect.fail(`${JSON.stringify(html)}: counted ${count}, the browser made ${real}`);
    }
  };

  it("never counts fewer elements than the browser creates", () => run(20261224, 12_000, 0), 60_000);
  it("nor when a pattern repeats", () => run(20261225, 2_500, 30), 60_000);
  it("nor when what comes before decides how much is reopened", () => run(20261226, 6_000, 0, true), 60_000);
});

describe("countParsed: attributes", () => {
  const attributes = (html: string): number => countParsed(html, Infinity).attributes;
  const cases: Array<[string, number]> = [
    ["", 0],
    ["plain text = \"quoted\" 'words' / a b c", 0],
    ["a < b c d", 0],
    ["<p>a b c</p>", 0],
    ["<p a b=1 c='x y' d=\"x y\">e f g h i j", 4],
    ["<p/a/b/c/>", 3],
    ["<p a=\"1\"b='2'c=3 d>", 4],
    ["<p a = 1 b\n=\t2 c>", 3],
    ["<p a=b/c/d e>", 2],
    ["<p a==b =c ==>", 2],
    ["<p a=>b c d", 1],
    ["<p a a a>", 3],
    ["</p a b>", 2],
    ["<p a='>' b='>' c>", 3],
    ["<p a<b <c>", 2],
    ["<p a><i b c><u d>", 2],
    ["<title><p a='</title><p b c>'>", 2],
    ["<!a b c><?a b c>", 0],
    ["<p\ra\fb>", 2],
    // Not tags: these used to be counted.
    ["<!-- <p a b c> -->", 0],
    ["<script>for (i=0;i<n && a b c d e f;i++) if (x>y) z()</script>", 0],
    ["<style>a<b c d e {}</style><textarea><p a b></textarea>", 0],
    ["<p title='<p a b c d>'>", 1],
    // Tags again, because the browser says so.
    ["<svg><style><p a b c></style></svg>", 3],
    ["<script></script><p a b c>", 3],
    // The parser puts the attributes of all of these on one element.
    ["<html a b><html c d>", 4],
    ["<html a b><html a b>", 2],
  ];
  for (const [html, expected] of cases) {
    it(`${JSON.stringify(html)}: ${expected}`, () => expect(attributes(html)).toBe(expected));
  }

  it("never counts fewer than an element gets, on random markup", () => {
    const prng = makeRng(20261223);
    const parts = [
      "<",
      "<",
      "</",
      "a",
      "b",
      "p",
      ">",
      "/",
      "=",
      '"',
      "'",
      " ",
      " ",
      "\n",
      "!",
      "-",
      "<p",
      "<script>",
      "</script",
      "<svg>",
      "<title>",
      "<!--",
      "-->",
    ];
    for (let n = 0; n < 10_000; n++) {
      const html = many(1 + prng.int(40), () => parts[prng.int(parts.length)]!);
      const div = inert.createElement("div");
      div.innerHTML = html;
      const real = Math.max(0, ...Array.from(div.querySelectorAll("*"), (el) => el.attributes.length));
      if (attributes(html) < real) expect.fail(`${JSON.stringify(html)}: counted ${attributes(html)}, an element has ${real}`);
    }
  });
});

describe("countParsed: cost beyond the number of elements", () => {
  const cost = (html: string): number => countParsed(html, Infinity).cost;

  it("is the number of elements for ordinary markup", () => {
    const html = `<h1 class="a">x</h1>${'<p>x <a href="https://example.com/" title="y">y</a> <b>z</b></p>'.repeat(100)}`;
    expect(Math.round(cost(html))).toBe(301);
  });

  it("counts a copy of a formatting element with many attributes or long values more than once", () => {
    const reopened = "<p>x".repeat(100);
    expect(cost(`<p><b>${reopened}`)).toBeLessThan(203);
    expect(cost(`<p><b${many(64, (i) => ` a${i}`)}>${reopened}`)).toBeGreaterThan(400);
    expect(cost(`<p><b title="${"x".repeat(5_000)}">${reopened}`)).toBeGreaterThan(700);
  });

  it("counts comparing many open formatting elements with each other", () => {
    const attributes = many(40, (i) => ` a${i}`);
    const html = many(1_000, (i) => `<b${attributes} id=${i}>`);
    expect(countParsed(html, Infinity).elements).toBe(1_000);
    expect(cost(html)).toBeGreaterThan(8_000);
    expect(cost(many(1_000, (i) => `<b${attributes} id=${i}>x</b>`))).toBeLessThan(1_100);
  });
});
