import { describe, it, expect } from "vitest";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { readFileSync } from "node:fs";

/**
 * `dompurify` is pinned to one exact version (profile output stability depends on it), and that version is written
 * in several places: `package.json`, `jsr.json`'s import map, and the CDN/`mport` snippets in the README and doc
 * comments. A bump that misses one of them ships docs that load a different DOMPurify than the package was tested
 * with (safe-fragment#20). The floor is the first version outside the advisories listed in that issue; it only goes up.
 */
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const read = (path: string): string => readFileSync(resolve(root, path), "utf8");
const FLOOR = [3, 5, 1] as const;

/** Every `dompurify@<version>` in a text, without regular expressions on anything but the version itself. */
function mentionedVersions(text: string): string[] {
  const found: string[] = [];
  const marker = "dompurify@";
  for (let at = text.indexOf(marker); at !== -1; at = text.indexOf(marker, at + 1)) {
    let end = at + marker.length;
    while (end < text.length && (text[end] === "." || (text[end]! >= "0" && text[end]! <= "9"))) end++;
    found.push(text.slice(at + marker.length, end).replace(/\.$/, ""));
  }
  return found;
}

describe("the dompurify pin", () => {
  const pin = (JSON.parse(read("package.json")) as { dependencies: Record<string, string> }).dependencies.dompurify!;

  it("is an exact version, at or above the floor", () => {
    expect(pin).toMatch(/^\d+\.\d+\.\d+$/);
    const parts = pin.split(".").map(Number);
    const belowFloor = FLOOR.some((min, i) => parts[i]! < min && FLOOR.slice(0, i).every((m, j) => parts[j] === m));
    expect(belowFloor, `dompurify ${pin} is below ${FLOOR.join(".")}`).toBe(false);
  });

  it("is the version that is installed", () => {
    expect((JSON.parse(read("node_modules/dompurify/package.json")) as { version: string }).version).toBe(pin);
  });

  it("is the version in jsr.json's import map", () => {
    expect((JSON.parse(read("jsr.json")) as { imports: Record<string, string> }).imports.dompurify).toBe(`npm:dompurify@${pin}`);
  });

  for (const file of ["README.md", "docs/review/README.md", "src/render/register.ts"]) {
    it(`is the only dompurify version named in ${file}`, () => {
      const text = read(file);
      const versions = [
        ...mentionedVersions(text),
        ...(file === "docs/review/README.md" ? [text.split("exact version (`")[1]?.split("`")[0] ?? "missing"] : []),
      ];
      expect(versions.length).toBeGreaterThan(0);
      expect([...new Set(versions)]).toEqual([pin]);
    });
  }
});
