import { describe, it, expect, afterEach } from "vitest";
import { registerSafeFragment } from "../../src/render/register.js";
import type { SafeFragmentElement } from "../../src/render/element-types.js";
import type { InertRealmMode } from "../../src/platform/realm.js";

// The realm is cached per window, so this runs in its own file, "document" before "iframe".
const live: HTMLElement[] = [];
afterEach(() => {
  while (live.length) live.pop()!.remove();
});

/** Renders one element registered with `inertRealm` and counts the iframes added to the page, however briefly. */
async function iframesAdded(tagName: string, inertRealm: InertRealmMode): Promise<number> {
  registerSafeFragment({ tagName, inertRealm });
  const el = document.createElement(tagName) as SafeFragmentElement;
  el.setAttribute("profile", "article-v1");
  el.setAttribute("render-mode", "manual");
  document.body.appendChild(el);
  live.push(el);
  el.html = "<p>hello</p>";

  const records: MutationRecord[] = [];
  const observer = new MutationObserver((batch) => void records.push(...batch));
  observer.observe(document, { childList: true, subtree: true });
  const { status } = await el.render();
  records.push(...observer.takeRecords());
  observer.disconnect();
  expect(status).toBe("rendered");
  expect(el.getRenderedRoot()!.textContent).toBe("hello");
  return records.flatMap((r) => [...r.addedNodes]).filter((n) => n.nodeName === "IFRAME").length;
}

describe("registerSafeFragment({ inertRealm })", () => {
  it('"document" adds no iframe to the page', async () => {
    expect(await iframesAdded("sf-realm-document", "document")).toBe(0);
  });

  it('"iframe" parses in an iframe in every browser', async () => {
    expect(await iframesAdded("sf-realm-iframe", "iframe")).toBeGreaterThan(0);
  });
});
