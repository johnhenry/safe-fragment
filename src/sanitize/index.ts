import type { ProfileDefinition } from "../policy/profile.js";
import type { SanitizationReport, SanitizationNote, IdPolicy } from "../types.js";
import { SafeFragmentError } from "../errors.js";
import { hasNativeSanitizer } from "./capabilities.js";
import { buildBaselineConfig } from "./config.js";
import { sanitizeWithNative } from "./native.js";
import { sanitizeWithDOMPurify, getRealmDOMPurify, peekRealmDOMPurify, type DOMPurifyLoader } from "./dompurify.js";
import { enforceProfile } from "./enforce.js";
import { rebuildWithLength } from "./rebuild.js";
import type { CidResolver } from "../policy/cid.js";
import { getInertRealm, type InertRealmMode } from "../platform/realm.js";
import { countParsed } from "./parse-count.js";

/** Default cap on the markup string handed to a sanitizer (UTF-16 code units); see `SanitizeOptions.maxInputLength`. */
export const DEFAULT_MAX_INPUT_LENGTH = 1_000_000;

/** Default cap on the number of `<` characters in the markup handed to an engine; see `SanitizeOptions.maxMarkupCount`. Set from `npm run bench` (safe-fragment#5). */
export const DEFAULT_MAX_MARKUP_COUNT = 6_500;

/** Default cap on the number of attributes of one tag; see `SanitizeOptions.maxAttributesPerTag`. */
export const DEFAULT_MAX_ATTRIBUTES_PER_TAG = 250;

function assertInputWithinLimit(html: string, options: SanitizeOptions): void {
  const limit = options.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;
  if (typeof html !== "string") {
    throw new SafeFragmentError("INVALID_SOURCE", `The markup source must be a string, got ${html === null ? "null" : typeof html}.`);
  }
  if (html.length > limit) {
    throw new SafeFragmentError("SOURCE_TOO_LARGE", `The markup source is ${html.length} characters; the limit is ${limit} (maxInputLength).`, {
      details: { length: html.length, limit },
    });
  }
}

/**
 * An engine's cost grows with the number of nodes, faster than linearly for some markup, and one engine call cannot be
 * interrupted, so the amount of markup is bounded before either engine runs (safe-fragment#5). Every element and comment
 * in the input needs a `<`, so counting that character needs no parsing; it overcounts (end tags, text such as `a < b`).
 */
function assertMarkupWithinLimit(html: string, options: SanitizeOptions): void {
  const limit = options.maxMarkupCount ?? DEFAULT_MAX_MARKUP_COUNT;
  let markupCount = 0;
  for (let i = html.indexOf("<"); i !== -1; i = html.indexOf("<", i + 1)) markupCount++;
  if (markupCount > limit) {
    throw new SafeFragmentError("SOURCE_TOO_LARGE", `The markup source has ${markupCount} "<" characters; the limit is ${limit} (maxMarkupCount).`, {
      details: { markupCount, limit },
    });
  }
}

/**
 * Two things the number of `<` does not show, found by following the parser without building a DOM (`parse-count.ts`):
 *
 * - The parser opens a formatting element that was not closed by its own end tag again wherever content follows, so a
 *   short input can become far more elements than it has tags. Those elements count towards `maxMarkupCount` too.
 * - Parsing a tag, and removing or copying its attributes, compares attributes with each other in both engines, so a
 *   tag's cost grows with the square of its attribute count.
 */
function assertParsedWithinLimits(html: string, options: SanitizeOptions): void {
  const markupLimit = options.maxMarkupCount ?? DEFAULT_MAX_MARKUP_COUNT;
  const attributeLimit = options.maxAttributesPerTag ?? DEFAULT_MAX_ATTRIBUTES_PER_TAG;
  if (markupLimit === Infinity && attributeLimit === Infinity) return;
  const { cost, attributes: attributeCount } = countParsed(html, markupLimit);
  if (cost > markupLimit) {
    const message = `The parser would make more elements of the markup source than the limit of ${markupLimit} (maxMarkupCount). Formatting tags that are not closed are the usual reason.`;
    throw new SafeFragmentError("SOURCE_TOO_LARGE", message, { details: { elementCount: Math.ceil(cost), limit: markupLimit } });
  }
  if (attributeCount > attributeLimit) {
    const message = `The markup source has an element with ${attributeCount} attributes; the limit is ${attributeLimit} (maxAttributesPerTag).`;
    throw new SafeFragmentError("SOURCE_TOO_LARGE", message, { details: { attributeCount, limit: attributeLimit } });
  }
}

function assertIdPolicy(options: SanitizeOptions): void {
  const policy = options.idPolicy;
  if (policy !== undefined && policy !== "prefix" && policy !== "keep-in-shadow") {
    throw new SafeFragmentError("INVALID_OPTION", `idPolicy must be "prefix" or "keep-in-shadow", got ${JSON.stringify(policy)}.`, {
      details: { idPolicy: policy },
    });
  }
}

export interface SanitizeOptions {
  /**
   * `"prefix"` (default): every id gets `user-content-`. `"keep-in-shadow"`:
   * ids and references are left as written; ONLY valid when the caller
   * inserts the fragment into a shadow root (ADR 0005). Any other value
   * throws `INVALID_OPTION`.
   */
  idPolicy?: IdPolicy;
  /**
   * Largest accepted input, in UTF-16 code units (default 1,000,000). An
   * unbounded string is a denial-of-service lever: raise it deliberately. The
   * amount of markup in the input is bounded separately, by `maxMarkupCount`.
   */
  maxInputLength?: number;
  /**
   * Most `<` characters accepted in the input (default 6,500), counted before
   * either engine runs; more throws `SOURCE_TOO_LARGE`. An element with an end
   * tag has two. The elements that the parser would create are counted against
   * the same limit (`parse-count.ts`): unclosed formatting tags can make them
   * many more than the tags. Both engines get slower than linearly on some markup, so the
   * length alone is not enough to limit their time (docs/security-model.md,
   * "Cost and denial of service"). Not applied to `mode: "text"` profiles, which
   * parse nothing. `Infinity` turns it off.
   */
  maxMarkupCount?: number;
  /**
   * Most attributes accepted on one element (default 250), counted before
   * either engine runs; more throws `SOURCE_TOO_LARGE`. Not applied to
   * `mode: "text"` profiles. `Infinity` turns it off.
   */
  maxAttributesPerTag?: number;
  /** Force a specific engine, bypassing feature detection. Test-only; not exposed on the public custom-element API. */
  forceEngine?: "native" | "dompurify";
  /** True if the input was truncated upstream (e.g. by the `src` fetch size cap) before reaching the sanitizer. */
  truncated?: boolean;
  /** Base URL protocol-relative URLs inherit their scheme from; defaults to `doc.baseURI`. */
  baseUrl?: string;
  /** Maps `cid:` content-ids to URLs for profiles that list `cid:` (email-v1); without it `cid:` URLs are removed. Never fetched by the library. See `CidResolver`. */
  resolveCid?: CidResolver;
  /**
   * Where the engines parse (ADR 0012, safe-fragment#13): `"auto"` (default) uses a hidden same-origin `about:blank`
   * iframe on Chromium, where the default realm makes the browser's own parser report CSP violations for clean
   * output, and the default realm elsewhere; `"iframe"` forces the iframe (falls back if it cannot be made);
   * `"document"` always uses the default realm (`createHTMLDocument` + the page's window).
   */
  inertRealm?: InertRealmMode;
  /** Per-call DOMPurify loader; defaults to the one set via `registerSafeFragment`/`preloadSanitizer`, then to `import("dompurify")`. */
  loadDOMPurify?: DOMPurifyLoader;
}

export interface SanitizeResult {
  fragment: DocumentFragment;
  report: SanitizationReport;
}

/**
 * The single sanitization entry point. Picks an engine (native Sanitizer
 * API when available, DOMPurify otherwise), parses `html` into a detached,
 * inert `DocumentFragment`, then runs the shared `enforceProfile` pass --
 * the actual allowlist boundary -- identically regardless of which engine
 * did the parsing.
 *
 * `plain-text-v1` (and any future `mode: "text"` profile) never reaches
 * either engine at all: the input is wrapped in a single `Text` node, with
 * no HTML parser invoked on it whatsoever.
 *
 * Throws `SafeFragmentError` (never returns a partially-sanitized result)
 * if sanitization cannot be completed safely -- callers must treat a throw
 * here as "do not render", not as "render whatever we got back".
 */
export async function sanitize(doc: Document, html: string, profile: ProfileDefinition, options: SanitizeOptions = {}): Promise<SanitizeResult> {
  const start = nowMs();
  assertInputWithinLimit(html, options);
  assertIdPolicy(options);
  if (profile.mode === "text") return textResult(doc, html, profile, options, start);
  assertMarkupWithinLimit(html, options);
  assertParsedWithinLimits(html, options);

  const baseline = buildBaselineConfig(profile);
  const useNative = options.forceEngine === "native" || (options.forceEngine === undefined && hasNativeSanitizer(doc));

  if (useNative) {
    const out = sanitizeWithNative(doc, html, baseline, getInertRealm(doc, options.inertRealm));
    return finish(doc, out.fragment, "native", out.removedElements, out.removedAttributes, html, profile, options, start);
  }

  const purify = await getRealmDOMPurify(doc, options.inertRealm, options.loadDOMPurify);
  const out = sanitizeWithDOMPurify(purify, html, baseline);
  return finish(doc, out.fragment, "dompurify", out.removedElements, out.removedAttributes, html, profile, options, start);
}

/**
 * Synchronous variant. Works only when an engine is ready without any
 * `await`: the native Sanitizer API exists, or DOMPurify was already
 * created for this window (via `preloadSanitizer()` or a previous async
 * render). Otherwise it throws `SANITIZER_NOT_READY` -- it never falls back
 * to anything less safe.
 */
export function sanitizeSync(doc: Document, html: string, profile: ProfileDefinition, options: SanitizeOptions = {}): SanitizeResult {
  const start = nowMs();
  assertInputWithinLimit(html, options);
  assertIdPolicy(options);
  if (profile.mode === "text") return textResult(doc, html, profile, options, start);
  assertMarkupWithinLimit(html, options);
  assertParsedWithinLimits(html, options);

  const baseline = buildBaselineConfig(profile);
  const useNative = options.forceEngine === "native" || (options.forceEngine === undefined && hasNativeSanitizer(doc));
  if (useNative) {
    const out = sanitizeWithNative(doc, html, baseline, getInertRealm(doc, options.inertRealm));
    return finish(doc, out.fragment, "native", out.removedElements, out.removedAttributes, html, profile, options, start);
  }
  const purify = peekRealmDOMPurify(doc, options.inertRealm);
  if (!purify) {
    throw new SafeFragmentError(
      "SANITIZER_NOT_READY",
      "No sanitizer is ready synchronously: this browser has no native Sanitizer API (Element.setHTML) and DOMPurify has not been loaded yet. " +
        "Call `await preloadSanitizer()` first, or use the async sanitizeToFragment().",
    );
  }
  const out = sanitizeWithDOMPurify(purify, html, baseline);
  return finish(doc, out.fragment, "dompurify", out.removedElements, out.removedAttributes, html, profile, options, start);
}

function textResult(doc: Document, html: string, profile: ProfileDefinition, options: SanitizeOptions, start: number): SanitizeResult {
  const fragment = doc.createDocumentFragment();
  fragment.appendChild(doc.createTextNode(html));
  return {
    fragment,
    report: {
      profile: profile.name,
      engine: "native", // no engine ran; nominal value, not user-observable behavior
      removedElements: [],
      removedAttributes: [],
      rewrittenUrls: [],
      durationMs: nowMs() - start,
      inputLength: html.length,
      outputLength: html.length,
      truncated: options.truncated ?? false,
    },
  };
}

function finish(
  doc: Document,
  engineFragment: DocumentFragment,
  engine: "native" | "dompurify",
  engineRemovedElements: SanitizationNote[],
  engineRemovedAttributes: SanitizationNote[],
  html: string,
  profile: ProfileDefinition,
  options: SanitizeOptions,
  start: number,
): SanitizeResult {
  const enforced = enforceProfile(engineFragment, profile, {
    baseUrl: options.baseUrl ?? doc.baseURI,
    idPolicy: options.idPolicy,
    resolveCid: options.resolveCid,
  });
  const { fragment, length } = rebuildWithLength(engineFragment);
  return {
    fragment,
    report: {
      profile: profile.name,
      engine,
      removedElements: [...engineRemovedElements, ...enforced.removedElements],
      removedAttributes: [...engineRemovedAttributes, ...enforced.removedAttributes],
      rewrittenUrls: enforced.rewrittenUrls,
      durationMs: nowMs() - start,
      inputLength: html.length,
      outputLength: length,
      truncated: options.truncated ?? false,
    },
  };
}

function nowMs(): number {
  return typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();
}

export { SafeFragmentError };
