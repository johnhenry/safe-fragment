import { describe, it, expect } from "vitest";
import { sanitize } from "../../src/sanitize/index.js";
import { deriveProfile, getProfile } from "../../src/policy/registry.js";
import { hasNativeSanitizer } from "../../src/sanitize/capabilities.js";
import { BENIGN_CORPUS } from "../fixtures/benign-corpus.js";

const engines: Array<"native" | "dompurify"> = ["dompurify"];
if (hasNativeSanitizer(document)) engines.push("native");

describe("report precision: a benign input reports nothing removed (safe-fragment#9)", () => {
  for (const engine of engines) {
    describe(`engine: ${engine}`, () => {
      for (const input of ["<p>hi</p>", "<b>x</b>", "  <p>padded</p>\n", "plain text only"]) {
        it(`ui-v1 / article-v1: ${JSON.stringify(input)}`, async () => {
          for (const name of ["ui-v1", "article-v1"]) {
            const { report } = await sanitize(document, input, getProfile(name)!, { forceEngine: engine });
            expect(report.removedElements, `${name} removedElements`).toEqual([]);
            expect(report.removedAttributes, `${name} removedAttributes`).toEqual([]);
          }
        });
      }

      // Every benign fixture that does not itself expect something to vanish
      // must produce an empty report.
      for (const fixture of BENIGN_CORPUS.filter((f) => getProfile(f.profile)?.mode === "html" && !f.absent?.length)) {
        it(`benign corpus: ${fixture.name}`, async () => {
          const { report } = await sanitize(document, fixture.input, getProfile(fixture.profile)!, { forceEngine: engine });
          expect(report.removedElements).toEqual([]);
          expect(report.removedAttributes).toEqual([]);
        });
      }
    });
  }

  it("a genuine <remove> element written by the author is still reported (the wrapper DOMPurify injects is not)", async () => {
    for (const engine of engines) {
      const { report } = await sanitize(document, "<p>a</p><remove>b</remove>", getProfile("ui-v1")!, { forceEngine: engine });
      expect(
        report.removedElements.map((n) => n.tag),
        engine,
      ).toEqual(["remove"]);
    }
  });
});

describe("report parity: both engines list the same genuinely removed nodes", () => {
  const inputs: Array<[string, string]> = [
    ["unknown elements", "<p>a</p><marquee>m</marquee><blink>b</blink>"],
    ["dangerous containers", "<p>a</p><style>p{}</style><textarea>t</textarea>"],
    ["disallowed attributes", '<p style="color:red" data-x="1" foo="2">a</p>'],
    ["inside a table-less profile", "<table><tr><td>c</td></tr></table>"],
    ["a foreign subtree with attributes", '<svg viewBox="0 0 2 2"><circle r="1"/></svg>t'],
    ["a foreign subtree next to a disallowed attribute", '<div><svg><g fill="red"><circle r="1"/></g></svg><p style="color:red">a</p></div>'],
    ["MathML with attributes", '<p>a</p><math><mi mathvariant="bold">x</mi></math>'],
    ["elements inside a dangerous container", '<p>a</p><select name="s"><option value="1">o</option><option>p</option></select>'],
  ];
  for (const [label, input] of inputs) {
    it(label, async () => {
      if (engines.length < 2) return;
      const [d, n] = await Promise.all(engines.map((engine) => sanitize(document, input, getProfile("ui-v1")!, { forceEngine: engine })));
      const key = (x: { tag: string; attribute?: string }): string => `${x.tag}.${x.attribute ?? ""}`;
      expect(d!.report.removedElements.map(key).sort()).toEqual(n!.report.removedElements.map(key).sort());
      expect(d!.report.removedAttributes.map(key).sort()).toEqual(n!.report.removedAttributes.map(key).sort());
    });
  }
});

describe("report precision: a subtree that is removed whole is one removed element", () => {
  const key = (x: { tag: string; attribute?: string }): string => `${x.tag}.${x.attribute ?? ""}`;
  const rich = deriveProfile("article-v1", { name: "report-precision-rich-v1", svg: "static", mathml: "presentation" });

  for (const engine of engines) {
    describe(`engine: ${engine}`, () => {
      for (const name of ["article-v1", "ui-v1"]) {
        it(`${name}: nothing inside a dropped <svg> or <math> is listed`, async () => {
          const svg = await sanitize(document, '<svg viewBox="0 0 2 2"><g fill="red"><circle r="1"/></g></svg>t', getProfile(name)!, { forceEngine: engine });
          expect(svg.report.removedElements.map(key)).toEqual(["svg."]);
          expect(svg.report.removedAttributes).toEqual([]);
          const math = await sanitize(document, '<math><mi mathvariant="bold">x</mi></math>t', getProfile(name)!, { forceEngine: engine });
          expect(math.report.removedElements.map(key)).toEqual(["math."]);
          expect(math.report.removedAttributes).toEqual([]);
        });

        it(`${name}: a disallowed attribute outside the dropped subtree is still listed`, async () => {
          const { report } = await sanitize(document, '<p style="color:red">a</p><svg><circle r="1"/></svg><p foo="1">b</p>', getProfile(name)!, {
            forceEngine: engine,
          });
          expect(report.removedElements.map(key)).toEqual(["svg."]);
          expect(report.removedAttributes.map(key).sort()).toEqual(["p.foo", "p.style"]);
        });

        it(`${name}: a dangerous container is listed once, without its descendants`, async () => {
          const { report } = await sanitize(document, '<p>a</p><select name="s"><option value="1">o</option></select>', getProfile(name)!, {
            forceEngine: engine,
          });
          expect(report.removedElements.map(key)).toEqual(["select."]);
          expect(report.removedAttributes).toEqual([]);
        });
      }

      it("opted-in SVG: a disallowed attribute on a kept element is still listed", async () => {
        const { fragment, report } = await sanitize(document, '<svg viewBox="0 0 2 2"><circle r="1" foo="1"/></svg>', rich, { forceEngine: engine });
        expect(fragment.querySelector("circle")?.getAttribute("r")).toBe("1");
        expect(report.removedElements).toEqual([]);
        expect(report.removedAttributes.map(key)).toEqual(["circle.foo"]);
      });
    });
  }
});
