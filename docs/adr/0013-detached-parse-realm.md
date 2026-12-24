# ADR 0013: Detach the parse-realm iframe on Chromium; ADR 0012's attached iframe only moved the reports

## Status

Accepted. Corrects [ADR 0012](0012-parse-realm-iframe-for-csp.md) (its decision stands with the change below; its measurement was wrong).

## Context

ADR 0012 parsed in documents made from a hidden, attached, same-origin `about:blank` iframe because "it reports nothing". A strict-CSP demo
(Chromium, `style-src 'self'`, `article-v1`, `<p style="color:red">x</p>`) still logged two `style-src-attr` violations per render. They were
dispatched to the **iframe's** document, not the page's, and that is the whole story:

- An `about:blank` iframe inherits its creator's policy container, so the realm iframe enforces the page's CSP, `report-uri`/`report-to` included.
- Chromium's parser checks `style-src-attr` against the policy of the document's execution context; documents created from the iframe's
  `DOMImplementation` or `DOMParser` belong to the iframe's context. So every violation was still raised (a console error and a CSP report,
  `document-uri: "about"`, the page URL as `referrer`, and up to 40 characters of the attacker's `style` value as `script-sample` when the policy has
  `'report-sample'`); the event just fired on a document nobody listened to.
- `test/integration/csp-violations.test.ts` listened on the page's document only, which is why it measured zero.

Measured again (Chromium 153, Playwright, a header CSP with `report-uri` served by a local endpoint that counts the reports it receives):

| parse realm                      | native engine (`setHTML` + the report's inventory parse) | DOMPurify engine                                              | reports received |
| -------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------- | ---------------- |
| page (`inertRealm: "document"`)  | 2 × `style-src-attr` on the page                         | `style-src-attr` (+ `style-src-elem`, `base-uri`) on the page | 1 per violation  |
| attached iframe (ADR 0012)       | 2 × `style-src-attr` on the iframe                       | the same set, on the iframe                                   | 1 per violation  |
| iframe removed after it was made | none                                                     | none                                                          | **0**            |

The violation is raised by the parse itself (the parser setting the attribute), before any sanitizer config applies: `setHTML` with
`attributes: []`, `setHTMLUnsafe`, a `<template>`, `DOMParser`, `Document.parseHTMLUnsafe`/`parseHTML` and a plain `setAttribute("style")` all
report, so it happens whether or not the profile allows `style` (none does). Adopting or inserting the sanitized result into the page reports
nothing (no `style` survives, and adoption is not re-checked). Nothing was ever applied: the inline style is blocked, then removed. WebKit
reported nothing in any context; Firefox was not re-measured locally (it does not launch in this sandbox) and `"auto"` does not use the iframe
there.

Documents whose window has been detached (the iframe removed) have no execution context, so there is no policy to check and nothing to report.
Trusted Types are still enforced on a detached window's `DOMParser` (a string is refused), so this is not a way around ADR 0007.

## Decision

**On Chromium the realm iframe is attached only for as long as it takes to make it, then removed** (`src/platform/realm.ts`).

- `getInertRealm` appends the iframe to `<html>`, captures its window and `DOMImplementation`, runs an optional `prepare(win)` while it is attached,
  and removes it. The native engine needs nothing more: its inert documents come from that detached `DOMImplementation`.
- **DOMPurify needs a live window to be created** (`createDOMPurify(detachedWindow).isSupported` is `false`) and registers its Trusted Types
  policy lazily, on the first `sanitize()`; a detached window can no longer create a policy (`InvalidStateError`), after which DOMPurify fails.
  So `getRealmDOMPurify` creates the instance in `prepare`, and every instance is warmed with one `sanitize("")` at creation so the policy exists
  before the window is detached. If the cached realm is already detached and has no DOMPurify yet, a new realm replaces it (the native engine
  works with either). Still one instance, so one `dompurify` policy, per realm window.
- **Off Chromium, `inertRealm: "iframe"` keeps the attached iframe of ADR 0012.** WebKit's Trusted Types policies stop working once their window is
  detached (`TrustedTypePolicyOptions did not specify a 'createHTML' member`, measured), and neither WebKit nor (per CI) Firefox reports parser
  violations in the first place. `"auto"` never uses the iframe there.
- The fallbacks of ADR 0012 are unchanged: no iframe can be made, the page's own inert document is used.
- **Tests watch every document involved.** `test/helpers/csp.ts` listens on the page and on every iframe inserted into it (by wrapping the
  insertion methods, with a `MutationObserver` that fails the test if an iframe is inserted another way), for both
  `csp-violations.test.ts` and `trusted-types-violations.test.ts`. Against the ADR 0012 code these tests fail; the "orrery" input is a test of its own.

## Consequences

- With the default, sanitizing hostile input on Chromium raises zero violations and sends zero reports, in every document.
- **Footprint shrinks:** nothing stays in the page. An iframe is inserted and removed in the same task, once per document (twice if DOMPurify is
  created after the native engine already made the realm); a `MutationObserver` sees that pair, `querySelectorAll("iframe")` sees nothing. The
  detached window is kept alive for the document's lifetime (a `WeakMap` keyed by the document).
- The `userAgentData` proxy now also decides whether to detach. If a future Chromium starts checking CSP for detached contexts, or WebKit starts
  reporting, the test that watches every document fails rather than going quiet.
- `"document"` is unchanged and still reports the irreducible set pinned in the test.

## Addendum (2026-12-23): `on*` attributes and `script-src-attr` (safe-fragment#18)

A report said that sanitizing input with `on*` attributes raised two `script-src-attr` violations per handler under a `script-src` without
`'unsafe-inline'`. It is the same mechanism as `style-src-attr` above, in one Chromium line, and it reaches the page only where the detached realm
is not used.

When the browser checks an inline handler against the policy differs by version. Measured with a plain `setAttribute("onclick", …)` and with
`setHTML`/`DOMParser` parses, policy `script-src '<hash>'`:

| browser                                  | checks an `on*` attribute                                                                                                                     |
| ---------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Chromium 153.0.8010.12                   | only when the handler is about to run (never, for markup that is sanitized)                                                                   |
| Chromium 156.0.8078.4 and 156.0.8078.129 | when the attribute is set, in every document that shares the page's execution context (the same contexts as `style-src-attr`)                 |
| Chrome 159.0.8154.113, 162.0.8234.0      | when the attribute is set on an element of the live document; not in `createHTMLDocument`, `<template>`, `DOMParser` or `parseHTML` documents |
| Firefox 155.0                            | when it is set with `setAttribute` on an element of the live document; not in any parse, and not in an inert document                         |

In all of them, documents of the detached realm report nothing. So, per `on*` attribute in the input (`<safe-fragment>` and `sanitizeToFragment`,
`main` at `084cf2b` and the published `0.0.0` and `0.0.1`):

| where the engines parse                                            | Chromium 153 | Chromium 156.0.8078       | Chrome 159, 162 | Firefox 155 |
| ------------------------------------------------------------------ | ------------ | ------------------------- | --------------- | ----------- |
| default (`"auto"`), an ordinary page                               | 0            | 0                         | 0               | 0           |
| `inertRealm: "document"`                                           | 0            | 2 (native), 1 (DOMPurify) | 0               | 0           |
| a sandboxed document without `allow-same-origin`, any `inertRealm` | 0            | 2 (native), 1 (DOMPurify) | 0               | 0           |

The native engine parses twice per render (the sanitizing `setHTML` and the report's inventory parse), hence two. No handler is compiled or run in
any row, Trusted Types violations stay at zero, and the output has no `on*` attribute.

**Why the sandboxed row cannot be fixed here.** A document sandboxed without `allow-same-origin` has an opaque origin, and so does each
`about:blank` iframe it creates, a different one: `contentDocument` is `null` and the realm cannot be captured. `getInertRealm` removes the iframe
again and uses the page's own inert document, which is the documented fallback. Every other document such a page can make
(`createHTMLDocument`, `new Document()`, a `<template>`'s, `DOMParser`'s, XML documents) shares its execution context and is checked the same way,
so there is no context without a policy to parse in. Removing `on*` from the input before it is parsed would take an HTML tokenizer of our own in
front of the browser's, which this package does not do (see Non-goals in `AGENTS.md`).

**What changed.** Nothing in `src/`. `test/integration/csp-violations.test.ts` now runs the report's inputs under the report's policy on every engine
and profile with the default options (zero violations in every document), covers the no-realm fallback (same output, no iframe left behind, nothing
reported except `script-src-attr` on Chromium), and lists `script-src-attr` in the set `inertRealm: "document"` may report on Chromium for inputs
with handlers. Before that, six tests of that file failed on Chromium 156.0.8078.4.

## Addendum (2026-12-23): Chromium outside a secure context (safe-fragment#25)

`navigator.userAgentData` exists only in secure contexts, so on a page served over plain HTTP (not localhost) `"auto"` did not recognize Chromium,
parsed in the page's own inert document, and the reports of safe-fragment#13 came back (Chromium 153: 2 × `style-src-attr` for `<p style>`, same
clean output). `isChromiumLike` now has a second signal, used only when `userAgentData` is missing **and** the page is not a secure context: the
user agent contains `Chrome/` and `navigator.vendor` is `"Google Inc."`.

- It must not match WebKit, whose Trusted Types policies stop working in a detached window. Safari's user agent has no `Chrome/`, Chrome on iOS
  uses `CriOS/`, and the vendor there is Apple's; the vendor check also covers a WebKit or Firefox whose user agent string alone is overridden.
- In a secure context without `userAgentData` nothing changes: that is Firefox, WebKit, or a Chromium older than the property.
- `test/package/insecure-context.test.ts` opens a real plain-HTTP page in every engine: no CSP report and nothing left in the page anywhere, a realm
  iframe on Chromium only, and working DOMPurify under Trusted Types on WebKit.
