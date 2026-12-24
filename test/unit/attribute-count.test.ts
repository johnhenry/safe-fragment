import { describe, it, expect } from "vitest";
import { maxAttributesInOneTag } from "../../src/sanitize/attribute-count.js";
import { makeRng } from "../fuzz/prng.js";

/** The tag states of the HTML tokenizer (WHATWG 13.2.5.8 to 13.2.5.40) from one tag start, written state by state: the slow, plain version of the scan. */
function attributesFrom(html: string, nameStart: number): number {
  type State = "tagName" | "beforeName" | "name" | "afterName" | "beforeValue" | '"' | "'" | "unquoted" | "afterQuoted" | "selfClosing";
  let state: State = "tagName";
  let count = 0;
  for (let i = nameStart; i < html.length; i++) {
    const c = html[i]!;
    const space = " \t\n\f\r".includes(c);
    if (state === '"' || state === "'") {
      if (c === state) state = "afterQuoted";
      continue;
    }
    if (c === ">") return count;
    if (state === "tagName") state = space ? "beforeName" : c === "/" ? "selfClosing" : state;
    else if (state === "name") state = space ? "afterName" : c === "/" ? "selfClosing" : c === "=" ? "beforeValue" : state;
    else if (state === "unquoted") state = space ? "beforeName" : state;
    else if (state === "beforeValue") {
      if (!space) state = c === '"' || c === "'" ? c : "unquoted";
    } else if (state === "afterName" && (space || c === "=")) state = c === "=" ? "beforeValue" : state;
    else if (space) state = "beforeName";
    else if (c === "/") state = "selfClosing";
    else {
      count++;
      state = "name";
    }
  }
  return count;
}

function reference(html: string): number {
  let max = 0;
  for (let i = 0; i < html.length; i++) {
    if (html[i] !== "<") continue;
    const start = html[i + 1] === "/" ? i + 2 : i + 1;
    if (/^[a-z]$/i.test(html[start] ?? "")) max = Math.max(max, attributesFrom(html, start));
  }
  return max;
}

describe("maxAttributesInOneTag", () => {
  const cases: Array<[string, number]> = [
    ["", 0],
    ["plain text = \"quoted\" 'words' / a b c", 0],
    ["a < b c d", 0],
    ["<", 0],
    ["</", 0],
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
    ["<!-- <p a b c> -->", 3],
    ["<title><p a='</title><p b c>'>", 2],
    ["<p a b c", 3],
    ["<!a b c><?a b c>", 0],
    ["<p\ra\fb>", 2],
  ];
  for (const [html, expected] of cases) {
    it(`${JSON.stringify(html)}: ${expected}`, () => {
      expect(maxAttributesInOneTag(html)).toBe(expected);
      expect(reference(html)).toBe(expected);
    });
  }

  it("equals the highest count over every possible tag start, on random markup", () => {
    const prng = makeRng(20261223);
    const parts = ["<", "<", "</", "a", "b", "p", ">", "/", "=", '"', "'", " ", " ", "\n", "!", "-"];
    for (let n = 0; n < 30_000; n++) {
      let html = "";
      const length = 1 + prng.int(40);
      for (let i = 0; i < length; i++) html += parts[prng.int(parts.length)]!;
      if (maxAttributesInOneTag(html) !== reference(html)) expect.fail(`${JSON.stringify(html)}: ${maxAttributesInOneTag(html)}, not ${reference(html)}`);
    }
  });
});
