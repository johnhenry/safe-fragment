/**
 * Counts what the HTML parser will create for an input, without creating it (`countParsed`).
 *
 * The number of tags in an input does not limit the number of elements the parser makes from it: a formatting element
 * (`<b>`, `<a>`, `<font>`, ...) that was closed by something other than its own end tag is opened again in the next place
 * that has content, as often as that happens (WHATWG 13.2.4.3, "reconstruct the active formatting elements"). So this
 * follows the parser: its tokenizer, the stack of open elements, the list of active formatting elements and the adoption
 * agency algorithm, with element names only. It makes no DOM and stops at the limit, so its own cost is bounded.
 *
 * It must not count fewer elements than a browser creates. Where browsers differ (`ParserVariant`) the highest count
 * is used. `test/unit/parse-count.test.ts` compares it with the running browser's parser on
 * realistic and on random markup.
 */

// What an element does to the elements around it, as bits.
const SPECIAL = 1;
/** Ends the search for an open element ("has an element in scope"). */
const SCOPE = 2;
const LIST_SCOPE = 4;
const BUTTON_SCOPE = 8;
const TABLE_SCOPE = 16;
/** Its end tag may be left out ("generate implied end tags"). */
const IMPLIED = 32;
/** Sets the insertion mode of what is inside it. */
const MODE = 64;
const HEADING = 128;
/** Foreign element whose content is parsed as HTML; text only for the MathML ones. */
const HTML_INSIDE = 256;
const TEXT_INSIDE = 512;
const FOREIGN = 1024;

const ANY_SCOPE = SCOPE | LIST_SCOPE | BUTTON_SCOPE;

const FLAGS = new Map<string, number>();
function flag(names: string, bits: number): void {
  for (const name of names.split(" ")) FLAGS.set(name, (FLAGS.get(name) ?? 0) | bits);
}

const VOID_IN_BODY = "area br embed img keygen wbr input";
const VOID_ELSEWHERE = "base basefont bgsound link meta param source track hr";
/** Start tags that close an open `<p>`. */
const BLOCKS =
  "address article aside blockquote center details dialog dir div dl fieldset figcaption figure footer header hgroup main menu nav ol p search section summary ul pre listing";
const HEADINGS = "h1 h2 h3 h4 h5 h6";
const TABLE_PARTS = "caption col colgroup tbody td tfoot th thead tr";

flag(`${VOID_IN_BODY} ${VOID_ELSEWHERE} ${BLOCKS} ${HEADINGS} ${TABLE_PARTS}`, SPECIAL);
flag(
  "applet body button dd dt form frame frameset head html iframe li marquee noembed noframes noscript object plaintext script select style table template textarea title xmp",
  SPECIAL,
);
flag("applet caption html table td th marquee object template", ANY_SCOPE);
flag("ol ul", LIST_SCOPE);
flag("button", BUTTON_SCOPE);
flag("html table template", TABLE_SCOPE);
flag("dd dt li optgroup option p rb rp rt rtc", IMPLIED);
flag("html template table caption colgroup tbody tfoot thead tr td th", MODE);
flag(HEADINGS, HEADING);
// Foreign elements are named "svg title", "math mi": a tag name cannot contain a space.
const FOREIGN_SCOPE = FOREIGN | SPECIAL | ANY_SCOPE;
for (const name of ["foreignobject", "desc", "title"]) FLAGS.set(`svg ${name}`, FOREIGN_SCOPE | HTML_INSIDE);
for (const name of ["mi", "mo", "mn", "ms", "mtext"]) FLAGS.set(`math ${name}`, FOREIGN_SCOPE | TEXT_INSIDE);
FLAGS.set("math annotation-xml", FOREIGN_SCOPE);

const words = (names: string): ReadonlySet<string> => new Set(names.split(" "));
const FORMATTING = words("a b big code em font i nobr s small strike strong tt u");
const CLOSES_P = words(BLOCKS);
const VOID_REOPENING = words(VOID_IN_BODY);
const VOID = words(VOID_ELSEWHERE);
const HEADING_TAGS = words(HEADINGS);
const TABLE_PART_TAGS = words(TABLE_PARTS);
const SCOPED = words("applet marquee object");
const IGNORED_START = words("html body head frame frameset");
const RAW_TEXT = words("script style title textarea xmp iframe noembed noframes");
/** Closed by its end tag wherever it is open in scope, with everything in it. */
const BLOCK_END = words(`${BLOCKS} button form`);
const LEAVES_FOREIGN = words(
  "b big blockquote body br center code dd div dl dt em embed h1 h2 h3 h4 h5 h6 head hr i img li listing menu meta nobr ol p pre ruby s small span strong strike sub sup table tt u ul var",
);
const SECTIONS = words("tbody thead tfoot");

interface Open {
  name: string;
  flags: number;
  /** The same number for formatting elements with the same name and attributes; at most three of those are reopened. */
  kind: number;
  /** What a copy of it counts. */
  weight: number;
  /** See `Tag`. */
  names?: string;
  unclear?: boolean;
  open: boolean;
  /** For an `<option>`: the cost and the position where it started. */
  from?: { cost: number; position: number };
}

/** A tag as the tokenizer reads it. */
interface Tag {
  name: string;
  isEnd: boolean;
  attributes: Map<string, string>;
  /** Attributes, duplicates included. */
  count: number;
  selfClosing: boolean;
  /** The input ends in the tag, which is dropped. */
  cut: boolean;
  /** Where it ends. */
  end: number;
  length: number;
  /** For formatting elements: the same for the same name and attributes. */
  key: string;
  /** Its name and attribute names, and whether the values may equal others that are written differently (`&sol;` and `/`). */
  names: string;
  unclear: boolean;
}

/** What a start tag did: used up, changed the mode so that it is looked at again, or left to the rules for the body. */
type Step = "done" | "again" | "body";

/** An entry of the list of active formatting elements; `null` is a marker. */
type Entry = Open | null;

export interface ParseCount {
  /** Elements the parser creates. */
  elements: number;
  /** The same, plus what else takes the parser or the sanitizer long, expressed in elements. */
  cost: number;
  /** The most attributes on one element, duplicates included. */
  attributes: number;
}

/** Where browsers parse the same input differently. */
export interface ParserVariant {
  engine: "blink" | "gecko" | "webkit";
  /** Only a few tags count in a `<select>` (every browser before 2025). */
  oldSelect: boolean;
  /** The adoption agency algorithm copies every formatting element it passes, not three (Chromium before 151). */
  oldAdoption: boolean;
  /** `<noscript>` holds text, not markup (Firefox, except in `DOMParser`). */
  rawNoscript: boolean;
  /** `<command>` has no content (Chromium 143, not 153). */
  oldCommand: boolean;
  /** `<![CDATA[` directly in `<foreignObject>`, `<mi>` and the like is a comment up to the next `>` (Chromium 143 to 153, not 159). */
  oldCdata: boolean;
  /** Parsed as a page (`DOMParser`), where `</body>` counts: Chromium and WebKit reopen nothing for spaces after it. */
  page: boolean;
}

const SPACE = "\\t\\n\\f\\r ";
const ATTRIBUTE = new RegExp(
  `[${SPACE}/]*(?:>|([^${SPACE}/>][^${SPACE}/>=]*)(?:[${SPACE}]*=[${SPACE}]*(?:"([^"]*)(?:"|$)|'([^']*)(?:'|$)|(?=>)|([^${SPACE}>"'][^${SPACE}>]*)))?)`,
  "y",
);
const TAG = new RegExp(`</?[a-zA-Z][^${SPACE}/>]*`, "y");
const ONLY_SPACE = new RegExp(`^[${SPACE}]*$`);
const SPACE_REFERENCE = /&(?:#(?:0*(?:9|10|12|13|32)(?![0-9])|[xX]0*(?:9|[aA]|[cC]|[dD]|20)(?![0-9a-fA-F]));?|Tab;|NewLine;)/g;
const NEWLINE = /^(?:\n|&#(?:0*10|[xX]0*[aA]);?|&NewLine;)$/;
const COMMENT_END = /-->|--!>/g;
/** What the parser replaces in a name, and in a value. */
const REPLACED = /[\0\ud800-\udfff]/g;
const REWRITTEN = /[&\0\r\ud800-\udfff]/;
const REFERENCE = /&(?:#(?:x([0-9a-f]+)|([0-9]+));?|(sol|plus);)/gi;
const lower = (text: string): string => text.replace(/[A-Z]+/g, (letters) => letters.toLowerCase());

/** An attribute value with the character references that can stand for a character of the values compared here. */
function decoded(value: string | undefined): string {
  return (value ?? "").replace(REFERENCE, (all, hex: string | undefined, decimal: string | undefined, name: string | undefined) => {
    if (name) return name === "sol" ? "/" : name === "plus" ? "+" : all;
    const code = hex ? parseInt(hex, 16) : Number(decimal);
    return code < 128 ? String.fromCharCode(code) : all;
  });
}

/**
 * What one copy of a formatting element counts. A copy has all the attributes and values of the first, so a long tag
 * makes each copy slow without adding elements.
 */
function copyWeight(attributes: number, tagLength: number): number {
  return 1 + Math.floor(attributes / 32) + Math.floor(tagLength / 1000);
}

/**
 * What comparing a new formatting element with the `others` in the list counts: the parser compares name and attributes
 * with each, so a long list is slow even when nothing is reopened.
 */
function compareCost(others: number, attributes: number): number {
  return (others * (40 + attributes * attributes)) / 80_000;
}

/**
 * What an element nested `depth` deep counts on top of itself. Both engines take time for each element that grows with
 * its depth, for some elements with the square of it. Ordinary pages stay below 100 (the deepest of 23,000 files: 43).
 */
function depthCost(depth: number): number {
  return depth > 100 ? (depth - 100) / 20 : 0;
}

class Counter {
  elements = 0;
  /** What costs time without being an element, in elements. */
  extra = 0;
  /** After `</body>` in a page, until there is content again. */
  private afterBody = false;
  /** Where a `<pre>` tag ended: the parser drops a newline there. */
  private afterPre = -1;
  /** Set once the open elements may not be what this browser has. */
  uncertain = false;
  /** The weight of all formatting elements in the input so far, and the highest of one. */
  private formatted = 0;
  private heaviest = 0;
  /** Set while a raw text element is open: the tokenizer skips to its end tag. */
  rawElement: Open | undefined;
  private readonly stack: Open[] = [];
  private readonly root = this.make("html");
  private readonly modes: Open[] = [this.root];
  /** The open elements that end the search for a scope. */
  private readonly scopes: Open[] = [this.root];
  private readonly list: Entry[] = [];
  /** The insertion mode inside each open `<template>`. */
  private readonly templates: string[] = [];
  private readonly kinds = new Map<string, number>();
  private form: Open | undefined;
  /** Where in the input the current token starts. */
  position = 0;
  /**
   * The browser copies the content of the chosen `<option>` into every `<selectedcontent>` of the `<select>`, while it
   * parses: how many of those the open `<select>` has, its largest option, and whether it has an option in an option.
   */
  private displays = 0;
  private largestOption = 0;
  private nestedOption = false;
  /** How many of each element are open, to answer most scope questions without a search. */
  private readonly openCount = new Map<string, number>();

  constructor(private readonly variant: ParserVariant) {
    this.stack.push(this.root);
    this.elements = 0; // The root is not counted.
  }

  get cost(): number {
    return this.elements + this.extra;
  }

  /** Counts the most that one more token can create, once `uncertain` is set. */
  addWorstCase(tag: string): void {
    // Reopening makes a copy of each formatting element at most; the adoption agency algorithm has 8 rounds of 4 copies.
    this.elements += FORMATTING.has(tag) ? 2 * this.formatted + 32 * this.heaviest + 1 : this.formatted + 4;
  }

  // Elements.

  private make(name: string, kind = 0, weight = 1): Open {
    this.elements++;
    this.extra += depthCost(this.stack.length);
    let flags = FLAGS.get(name) ?? (name.includes(" ") ? FOREIGN : 0);
    if (name === "select" && !this.variant.oldSelect) flags |= ANY_SCOPE;
    if ((name === "dialog" || name === "search") && this.variant.engine !== "gecko") flags &= ~SPECIAL;
    return { name, flags, kind, weight, open: false };
  }

  private get current(): Open {
    return this.stack[this.stack.length - 1]!;
  }

  private push(el: Open): Open {
    el.open = true;
    this.stack.push(el);
    if (el.flags & MODE) this.modes.push(el);
    if (el.flags & SCOPE) this.scopes.push(el);
    this.openCount.set(el.name, (this.openCount.get(el.name) ?? 0) + 1);
    return el;
  }

  private insert(name: string): Open {
    return this.push(this.make(name));
  }

  private closed(el: Open): void {
    el.open = false;
    if (el.from) this.countOption(el.from);
    this.openCount.set(el.name, this.openCount.get(el.name)! - 1);
  }

  private pop(): Open {
    const el = this.stack.pop()!;
    if (el.flags & MODE) this.modes.pop();
    if (el.flags & SCOPE) this.scopes.pop();
    this.closed(el);
    return el;
  }

  private openSelect(): void {
    if (!this.isOpen("select")) {
      this.displays = this.largestOption = 0;
      this.nestedOption = false;
    }
  }

  private openOption(option: Open): void {
    option.from = { cost: this.cost, position: this.position };
    if ((this.openCount.get("option") ?? 0) > 1) this.nestedOption = true;
    this.checkNestedOption();
  }

  /** The option is complete: it may be the chosen one. Its text and attributes are copied too, so length counts. */
  private countOption(from: { cost: number; position: number }): void {
    if (!this.isOpen("select") || this.cost === Infinity) return;
    const size = this.cost - from.cost + (this.position - from.position) / 100;
    this.largestOption = Math.max(this.largestOption, size);
    this.elements += Math.ceil(this.displays * size);
  }

  private openSelectedContent(): void {
    if (!this.isOpen("select")) return;
    this.displays++;
    // It may be filled at once, and the others again.
    this.elements += Math.ceil(this.displays * this.largestOption);
    this.checkNestedOption();
  }

  /** Not valid HTML, and Chromium (143 to 161) does not handle nested options that it has to copy, however few. */
  private checkNestedOption(): void {
    if (this.nestedOption && this.displays) this.extra = Infinity;
  }

  /** The input ends, which closes everything. */
  finish(): void {
    for (let i = this.stack.length - 1; i > 0; i--) {
      const { from } = this.stack[i]!;
      if (from) this.countOption(from);
    }
  }

  private isOpen(name: string): boolean {
    return !!this.openCount.get(name);
  }

  private popThrough(name: string): void {
    while (this.stack.length > 1 && this.pop().name !== name);
  }

  private popImplied(except = ""): void {
    while (this.current.flags & IMPLIED && this.current.name !== except) this.pop();
  }

  private inScope(name: string, barrier = SCOPE): boolean {
    if (!this.isOpen(name)) return false;
    for (let i = this.stack.length - 1; i > 0; i--) {
      const el = this.stack[i]!;
      if (el.name === name) return true;
      if (el.flags & barrier) return false;
    }
    return false;
  }

  /** A `<select>` ends a scope itself, so only the innermost of those can be it. */
  private get inSelect(): boolean {
    return !this.variant.oldSelect && this.scopes[this.scopes.length - 1]!.name === "select";
  }

  /** Closes `name` and everything in it, if it is in scope. */
  private closeInScope(name: string, barrier = SCOPE): boolean {
    if (!this.inScope(name, barrier)) return false;
    this.popThrough(name);
    return true;
  }

  // The list of active formatting elements.

  private reopen(): void {
    const { list } = this;
    let i = list.length;
    while (i > 0 && list[i - 1] && !list[i - 1]!.open) i--;
    for (; i < list.length; i++) list[i] = this.push(this.copy(list[i]!));
  }

  private copy(el: Open): Open {
    this.extra += el.weight - 1;
    const copy = this.make(el.name, el.kind, el.weight);
    copy.names = el.names;
    copy.unclear = el.unclear;
    return copy;
  }

  private clearToMarker(): void {
    while (this.list.length && this.list.pop());
  }

  private addFormatting(name: string, { attributes, key, length, names, unclear }: Tag): void {
    const { list, kinds } = this;
    const kind = kinds.get(key) ?? kinds.size + 1;
    kinds.set(key, kind);
    let alike = 0;
    let maybeAlike = 0;
    let i = list.length - 1;
    for (; i >= 0 && list[i]; i--) {
      const other = list[i]!;
      if (other.kind !== kind) {
        if (other.names === names && (unclear || other.unclear)) maybeAlike++;
      } else if (++alike === 3 && !(name === "nobr" && this.variant.engine === "gecko")) {
        // Firefox reopens any number of `<nobr>`.
        list.splice(i, 1);
        break;
      }
    }
    // Which one the browser leaves out of the list depends on the values.
    if (maybeAlike && alike + maybeAlike >= 3) this.uncertain = true;
    this.extra += compareCost(list.length - i, attributes.size);
    const weight = copyWeight(attributes.size, length);
    this.formatted += weight;
    this.heaviest = Math.max(this.heaviest, weight);
    const el = this.push(this.make(name, kind, weight));
    el.names = names;
    el.unclear = unclear;
    list.push(el);
  }

  private findFormatting(name: string): Open | undefined {
    for (let i = this.list.length - 1; i >= 0 && this.list[i]; i--) if (this.list[i]!.name === name) return this.list[i]!;
    return undefined;
  }

  /** The adoption agency algorithm: an end tag of a formatting element. */
  private adopt(name: string): void {
    const { list, stack } = this;
    if (this.current.name === name && !list.includes(this.current)) {
      this.pop();
      return;
    }
    for (let outer = 0; outer < 8; outer++) {
      const formatting = this.findFormatting(name);
      if (!formatting) return this.endOther(name);
      if (!formatting.open) {
        list.splice(list.indexOf(formatting), 1);
        return;
      }
      let furthest = -1;
      let at = stack.length - 1;
      for (; stack[at] !== formatting; at--) {
        if (stack[at]!.flags & SCOPE) return;
        if (stack[at]!.flags & SPECIAL) furthest = at;
      }
      if (furthest === -1) {
        while (this.pop() !== formatting);
        list.splice(list.indexOf(formatting), 1);
        return;
      }
      let bookmark: Open = formatting;
      let last = furthest;
      for (let i = furthest - 1, inner = 1; i > at; i--, inner++) {
        const node = stack[i]!;
        let index = list.indexOf(node);
        if (inner > 3 && index !== -1 && !this.variant.oldAdoption) {
          list.splice(index, 1);
          index = -1;
        }
        if (index === -1) {
          this.closed(node);
          stack.splice(i, 1);
          last--;
          continue;
        }
        const copy = this.copy(node);
        copy.open = true;
        node.open = false;
        list[index] = stack[i] = copy;
        // Firefox and WebKit leave the element where it was in the list.
        if (bookmark === formatting && this.variant.engine === "blink") bookmark = copy;
      }
      const copy = this.copy(formatting);
      copy.open = true;
      formatting.open = false;
      const old = list.indexOf(formatting);
      if (bookmark === formatting) list[old] = copy;
      else {
        list.splice(old, 1);
        list.splice(list.indexOf(bookmark) + 1, 0, copy);
      }
      stack.splice(at, 1);
      stack.splice(last, 0, copy);
    }
  }

  // Insertion modes.

  private get mode(): string {
    const el = this.modes[this.modes.length - 1]!;
    switch (el.name) {
      case "template":
        return this.templates[this.templates.length - 1]!;
      case "td":
      case "th":
        return "cell";
      case "tr":
        return "row";
      case "html":
        return "body";
      default:
        return SECTIONS.has(el.name) ? "section" : el.name;
    }
  }

  /** Before 2025 the parser ignored most tags in a `<select>`. */
  private get inOldSelect(): boolean {
    if (!this.variant.oldSelect || !this.isOpen("select")) return false;
    for (let i = this.stack.length - 1; i > 0; i--) {
      const { name, flags } = this.stack[i]!;
      if (name === "select") return true;
      if (flags & MODE) return false;
    }
    return false;
  }

  /** The current element's rules for foreign content (SVG, MathML) apply, not those for HTML. */
  private inForeign(tag: string): boolean {
    const { flags, name } = this.current;
    if (!(flags & FOREIGN)) return false;
    if (tag[0] === "/") return true;
    if (flags & HTML_INSIDE) return false;
    if (flags & TEXT_INSIDE) return tag === "mglyph" || tag === "malignmark";
    return !(name === "math annotation-xml" && tag === "svg");
  }

  text(text: Text, from: number): void {
    if (this.onlyForeign) return;
    if (this.inOldSelect) return;
    if (text === "none" || (text === "newline" && from === this.afterPre)) return;
    const space = text !== "other";
    if (space && this.afterBody) return;
    this.afterBody = false;
    this.checkColumns();
    if (this.mode === "colgroup" && this.current.name === "colgroup") {
      if (space) return;
      this.pop();
    }
    // Spaces between the parts of a table stay there; other text is moved out of it.
    if (space && this.variant.engine === "gecko" && ["table", "section", "row"].includes(this.mode)) return;
    if (space && (this.current.name === "table" || this.current.name === "tr" || SECTIONS.has(this.current.name))) return;
    this.reopen();
  }

  start(token: Tag): void {
    const { name: tag, attributes, selfClosing } = token;
    if (this.inForeign(tag)) {
      if (!LEAVES_FOREIGN.has(tag) && !(tag === "font" && (attributes.has("color") || attributes.has("face") || attributes.has("size")))) {
        this.startForeign(tag, attributes, selfClosing, this.current.name.startsWith("svg ") ? "svg" : "math");
        return;
      }
      this.leaveForeign();
    }
    if (tag !== "html") this.afterBody = false;
    let step: Step;
    do step = this.startInTable(tag, attributes);
    while (step === "again");
    this.checkColumns();
    if (step === "body") this.startInBody(token);
  }

  /** Firefox closes any element that is current here for the next text or tag, which is not followed further. */
  private checkColumns(): void {
    const { name } = this.current;
    if (this.variant.engine === "gecko" && this.mode === "colgroup" && name !== "colgroup" && name !== "template") this.uncertain = true;
  }

  /** The current element is foreign and nothing in it is parsed as HTML. */
  private get onlyForeign(): boolean {
    return (this.current.flags & (FOREIGN | HTML_INSIDE | TEXT_INSIDE)) === FOREIGN;
  }

  private leaveForeign(): void {
    while (this.onlyForeign) this.pop();
  }

  private startForeign(tag: string, attributes: Map<string, string>, selfClosing: boolean, namespace: string): void {
    const el = this.make(`${namespace} ${tag}`);
    if (el.name === "math annotation-xml" && /^(?:text\/html|application\/xhtml\+xml)$/i.test(decoded(attributes.get("encoding")))) el.flags |= HTML_INSIDE;
    if (!selfClosing) this.push(el);
  }

  private clearTo(names: ReadonlySet<string> | string): void {
    while (this.stack.length > 1) {
      const { name } = this.current;
      if (name === "template" || (typeof names === "string" ? name === names : names.has(name))) return;
      this.pop();
    }
  }

  private closeCell(): void {
    while (this.stack.length > 1) {
      const { name } = this.pop();
      if (name === "td" || name === "th") break;
    }
    this.clearToMarker();
  }

  /** The start tags that the table modes, `<template>` and the older `<select>` treat in their own way. */
  private startInTable(tag: string, attributes: Map<string, string>): Step {
    if (this.inOldSelect) return this.startInOldSelect(tag);
    const part = TABLE_PART_TAGS.has(tag);
    const { mode } = this;
    if (mode === "body") return "body";
    if (mode === "template") {
      if (!part) {
        if (!(this.variant.engine === "gecko" ? IN_HEAD : IN_HEAD_NOT_GECKO).has(tag)) this.templates[this.templates.length - 1] = "body";
        return "body";
      }
      this.templates[this.templates.length - 1] = tag === "col" ? "colgroup" : tag === "tr" ? "section" : tag === "td" || tag === "th" ? "row" : "table";
      return "again";
    }
    if (mode === "cell") {
      if (!part) return "body";
      this.closeCell();
      return "again";
    }
    if (mode === "caption") {
      if (!part) return "body";
      this.popThrough("caption");
      this.clearToMarker();
      return "again";
    }
    if (mode === "colgroup") {
      if (tag === "col") {
        this.make(tag);
        return "done";
      }
      if (tag === "template") return "body";
      if (this.current.name !== "colgroup") {
        return "done";
      }
      this.pop();
      return "again";
    }
    if (mode === "row") {
      if (tag === "td" || tag === "th") {
        this.clearTo("tr");
        this.insert(tag);
        this.list.push(null);
        return "done";
      }
      if (part) return this.closeTablePart("tr", ROW);
    }
    if (mode === "section") {
      if (tag === "tr" || tag === "td" || tag === "th") {
        this.clearTo(SECTIONS);
        this.insert("tr");
        return tag === "tr" ? "done" : "again";
      }
      if (part) return this.closeTablePart("", SECTIONS);
    }
    // In a table, outside its rows (and what the two modes above leave over).
    if (tag === "table") {
      if (!this.closeInScope("table", TABLE_SCOPE)) {
        return "done";
      }
      return "again";
    }
    if (part) {
      this.clearTo("table");
      if (tag === "caption") {
        this.list.push(null);
        this.insert(tag);
        return "done";
      }
      if (tag === "colgroup" || SECTIONS.has(tag)) {
        this.insert(tag);
        return "done";
      }
      this.insert(tag === "col" ? "colgroup" : "tbody");
      return "again";
    }
    if (tag === "input" && lower(decoded(attributes.get("type"))) === "hidden") {
      this.make(tag);
      return "done";
    }
    if (tag === "form") {
      // The specification ignores it in a <template>, Chromium does not.
      if (this.isOpen("template")) this.make(tag);
      else this.form ??= this.make(tag);
      return "done";
    }
    return "body";
  }

  /**
   * Whether `name` is open in this table. Firefox also finds the parts of a table around a `<template>`, and then closes
   * the template with them. Only misplaced tags in such a template lead there, so that is not followed: from there on, the worst case is counted.
   */
  private hasTablePart(name: string): boolean {
    const found = this.inScope(name, TABLE_SCOPE);
    if (!found && this.variant.engine === "gecko" && this.isOpen(name) && this.isOpen("template")) this.uncertain = true;
    return found;
  }

  /** Closes the open row or section for a tag that belongs outside it; the tag is ignored when there is none (in a `<template>`). */
  private closeTablePart(name: string, context: ReadonlySet<string>): Step {
    const open = name ? this.hasTablePart(name) : [...SECTIONS].some((section) => this.hasTablePart(section));
    if (open) {
      this.clearTo(context);
      this.pop();
    }
    return open ? "again" : "done";
  }

  private startInOldSelect(tag: string): Step {
    if (tag === "option" || tag === "optgroup" || tag === "hr") {
      if (this.current.name === "option") this.pop();
      if (tag !== "option" && this.current.name === "optgroup") this.pop();
      const el = this.make(tag);
      if (tag !== "hr") this.push(el);
    } else if (tag === "input" || tag === "keygen" || tag === "textarea" || tag === "select") {
      this.popThrough("select");
      if (tag !== "select") return "again";
    } else if (tag === "script" || tag === "template") {
      return "body";
    } else if ((tag === "table" || (TABLE_PART_TAGS.has(tag) && !tag.startsWith("col"))) && this.modes.length > 1) {
      this.popThrough("select");
      return "again";
    }
    return "done";
  }

  private startInBody(token: Tag): void {
    const { name: tag, attributes, selfClosing } = token;
    if (IGNORED_START.has(tag) || TABLE_PART_TAGS.has(tag)) return;
    if (CLOSES_P.has(tag) || HEADING_TAGS.has(tag) || tag === "table" || tag === "plaintext" || tag === "xmp" || tag === "hr") {
      this.closeInScope("p", BUTTON_SCOPE);
      if (HEADING_TAGS.has(tag) && this.current.flags & HEADING) this.pop();
      if (tag === "hr") {
        if (this.inSelect) this.popImplied();
        this.make(tag);
        return;
      }
      if (tag === "xmp") this.reopen();
      const el = this.insert(tag);
      if (tag === "xmp" || tag === "plaintext") this.rawElement = el;
      if (tag === "pre" || tag === "listing") this.afterPre = token.end;
      return;
    }
    if (tag === "form") {
      const inTemplate = this.isOpen("template");
      if (this.form && !inTemplate) return;
      this.closeInScope("p", BUTTON_SCOPE);
      const form = this.insert(tag);
      if (!inTemplate) this.form = form;
      return;
    }
    if (tag === "li" || tag === "dd" || tag === "dt") {
      for (let i = this.stack.length - 1; i > 0; i--) {
        const { name, flags } = this.stack[i]!;
        if (name === tag || (tag !== "li" && (name === "dd" || name === "dt"))) {
          this.popThrough(name);
          break;
        }
        if (flags & SPECIAL && name !== "address" && name !== "div" && name !== "p") break;
      }
      this.closeInScope("p", BUTTON_SCOPE);
      this.insert(tag);
      return;
    }
    if (VOID.has(tag) || (tag === "command" && this.variant.oldCommand)) {
      this.make(tag);
      return;
    }
    if (RAW_TEXT.has(tag) || (tag === "noscript" && this.variant.rawNoscript)) {
      // `xmp` is above.
      this.rawElement = this.insert(tag);
      return;
    }
    if (tag === "template") {
      this.insert(tag);
      this.list.push(null);
      this.templates.push("template");
      return;
    }
    if (tag === "option" || tag === "optgroup") {
      if (this.inSelect) this.popImplied(tag === "option" ? "optgroup" : "");
      else if (this.current.name === "option") this.pop();
    } else if (tag === "rb" || tag === "rtc" || tag === "rp" || tag === "rt") {
      if (this.inScope("ruby")) this.popImplied(tag === "rb" || tag === "rtc" ? "" : "rtc");
      this.insert(tag);
      return;
    } else if (tag === "button") {
      this.closeInScope("button");
    } else if (tag === "input" && !this.variant.oldSelect) {
      this.closeInScope("select");
    } else if (tag === "select" && !this.variant.oldSelect && this.closeInScope("select")) {
      return;
    } else if (tag === "a") {
      const open = this.findFormatting("a");
      if (open) {
        this.adopt("a");
        const index = this.list.indexOf(open);
        if (index !== -1) this.list.splice(index, 1);
        const at = open.open ? this.stack.indexOf(open) : -1;
        if (at !== -1) {
          this.stack.splice(at, 1);
          this.closed(open);
        }
      }
    }
    this.reopen();
    if (tag === "nobr" && this.inScope("nobr")) {
      // Firefox closes it only if it is also in the list after the last marker.
      if (this.variant.engine !== "gecko" || this.findFormatting("nobr")) this.adopt("nobr");
      this.reopen();
    }
    if (tag === "svg" || tag === "math") {
      this.startForeign(tag, attributes, selfClosing, tag);
    } else if (VOID_REOPENING.has(tag) || tag === "image") {
      this.make(tag);
    } else if (FORMATTING.has(tag)) {
      this.addFormatting(tag, token);
    } else {
      if (tag === "select") this.openSelect();
      const el = this.insert(tag);
      if (tag === "option") this.openOption(el);
      else if (tag === "selectedcontent") this.openSelectedContent();
      if (SCOPED.has(tag)) this.list.push(null);
    }
  }

  end(tag: string): void {
    if (this.current === this.rawElement) {
      this.pop();
      this.rawElement = undefined;
      return;
    }
    if (this.inForeign("/")) {
      if (tag === "br" || tag === "p") {
        // Firefox looks for the `<p>` from inside the foreign element, and then leaves that whatever it is.
        const found = tag === "br" || this.inScope(tag, BUTTON_SCOPE);
        this.leaveForeign();
        if (this.variant.engine === "gecko") {
          while (this.current.flags & FOREIGN) this.pop();
          if (!found) {
            this.make(tag);
            return;
          }
        }
      } else {
        const inSvg = this.current.name.startsWith("svg");
        const cased = CASED_SVG.has(tag) && this.variant.engine !== "gecko";
        const open = this.isOpen(`svg ${tag}`) || this.isOpen(`math ${tag}`);
        if (!open && cased) return;
        for (let i = this.stack.length - 1; open && i > 0; i--) {
          const el = this.stack[i]!;
          if (!(el.flags & FOREIGN)) {
            if (cased && inSvg) return;
            break;
          }
          if (el.name.slice(el.name.indexOf(" ") + 1) === tag && (!cased || el.name.startsWith("svg") === inSvg)) {
            while (this.pop() !== el);
            return;
          }
        }
      }
    }
    if (tag === "template") {
      if (!this.isOpen(tag)) return;
      this.popThrough(tag);
      this.clearToMarker();
      this.templates.pop();
      return;
    }
    if (this.inOldSelect) {
      if (tag === "select") this.popThrough(tag);
      else if (tag === "option" && this.current.name === tag) this.pop();
      else if (tag === "optgroup") {
        if (this.current.name === "option" && this.stack[this.stack.length - 2]!.name === tag) this.pop();
        if (this.current.name === tag) this.pop();
      } else if ((tag === "table" || (TABLE_PART_TAGS.has(tag) && !tag.startsWith("col"))) && this.inScope(tag, TABLE_SCOPE)) {
        this.popThrough("select");
        this.end(tag);
      }
      return;
    }
    if (tag === "table" || TABLE_PART_TAGS.has(tag)) {
      this.endTablePart(tag);
      return;
    }
    const { mode } = this;
    if (mode === "template") return;
    if (mode === "colgroup") {
      if (this.current.name !== "colgroup") return;
      this.pop();
    }
    if (tag === "html" || tag === "body") {
      if (this.variant.page && !this.stack.some((el, i) => i > 0 && el.flags & SCOPE)) this.afterBody = true;
      return;
    }
    this.afterBody = false;
    this.endInBody(tag);
  }

  private endTablePart(tag: string): void {
    const { mode } = this;
    if (mode === "body" || mode === "template" || tag === "col") return;
    if (tag === "colgroup") {
      if (this.current.name === tag) this.pop();
      return;
    }
    if (mode === "colgroup" && this.current.name === "colgroup") this.pop();
    if (mode === "caption" && tag !== "caption" && tag !== "table") return;
    if (this.variant.engine === "gecko" && mode === "section" && SECTIONS.has(tag) && this.isOpen(tag)) {
      // Firefox does not stop at this table.
      this.hasTablePart(tag);
      this.popThrough(tag);
      return;
    }
    const cell = tag === "td" || tag === "th";
    if (tag === "table" && mode !== "cell" && !this.hasTablePart(tag)) {
      // In a <template> there are rows without a table.
      if (mode === "caption") {
        this.popThrough(mode);
        this.clearToMarker();
      }
      if (mode === "row") this.closeTablePart("tr", ROW);
      this.closeTablePart("", SECTIONS);
      return;
    }
    if (!this.hasTablePart(tag) || (cell && mode !== "cell") || (tag === "caption" && mode !== "caption")) return;
    if (mode === "caption") {
      this.popThrough("caption");
      this.clearToMarker();
    } else if (cell) {
      this.popThrough(tag);
      this.clearToMarker();
    } else if (mode === "cell") {
      this.closeCell();
    }
    if (!cell && tag !== "caption") this.popThrough(tag);
  }

  private endInBody(tag: string): void {
    if (FORMATTING.has(tag)) {
      this.adopt(tag);
    } else if (tag === "br") {
      this.reopen();
      this.make(tag);
    } else if (tag === "p") {
      if (!this.closeInScope(tag, BUTTON_SCOPE)) this.make(tag);
    } else if (tag === "form" && !this.isOpen("template")) {
      let { form } = this;
      this.form = undefined;
      // Firefox closes the innermost form, which may be another one.
      if (form && this.variant.engine === "gecko") form = this.stack.findLast((el) => el.name === tag);
      if (!form?.open || !this.inScope(tag)) return;
      this.popImplied();
      this.stack.splice(this.stack.lastIndexOf(form), 1);
      this.closed(form);
      // Chromium goes on to close a form around it.
      if (this.variant.engine === "blink") this.endOther(tag);
    } else if (tag === "form" && this.variant.engine === "blink") {
      this.endOther(tag); // In a <template>.
    } else if (BLOCK_END.has(tag) || tag === "dd" || tag === "dt" || (!this.variant.oldSelect && tag === "select")) {
      this.closeInScope(tag);
    } else if (tag === "li") {
      this.closeInScope(tag, LIST_SCOPE);
    } else if (HEADING_TAGS.has(tag)) {
      for (let i = this.stack.length - 1; i > 0; i--) {
        const { flags } = this.stack[i]!;
        if (flags & HEADING) {
          while (!(this.pop().flags & HEADING));
          return;
        }
        if (flags & SCOPE) return;
      }
    } else if (SCOPED.has(tag)) {
      if (this.closeInScope(tag)) this.clearToMarker();
    } else {
      this.endOther(tag);
    }
  }

  private endOther(tag: string): void {
    if (!this.isOpen(tag)) return;
    for (let i = this.stack.length - 1; i > 0; i--) {
      const el = this.stack[i]!;
      const { name, flags } = el;
      if (name === tag) {
        // Firefox can close elements around it here.
        if (this.variant.engine === "gecko" && el !== this.current) this.popImplied();
        while (el.open) this.pop();
        return;
      }
      if (flags & SPECIAL) return;
    }
  }

  /** `<![CDATA[` starts text here, not a comment. */
  get allowsCdata(): boolean {
    return this.variant.oldCdata ? this.onlyForeign : !!(this.current.flags & FOREIGN);
  }
}

/**
 * SVG names that the parser writes in mixed case (`foreignObject`). Chromium and WebKit compare an end tag with the
 * changed name, so inside SVG it does not find an HTML or MathML element, and inside MathML not an SVG one.
 */
const CASED_SVG = words(
  "altglyph altglyphdef altglyphitem animatecolor animatemotion animatetransform clippath feblend fecolormatrix fecomponenttransfer fecomposite feconvolvematrix fediffuselighting fedisplacementmap fedistantlight fedropshadow feflood fefunca fefuncb fefuncg fefuncr fegaussianblur feimage femerge femergenode femorphology feoffset fepointlight fespecularlighting fespotlight fetile feturbulence foreignobject glyphref lineargradient radialgradient textpath",
);

const IN_HEAD = words("base basefont bgsound link meta noframes script style template title");
/** Chromium and WebKit take the others for content when they are the first in a `<template>`. */
const IN_HEAD_NOT_GECKO = words("link meta script style template");
const ROW = words("tr");

/** Where the end tag of a raw text element starts, or -1. `<!--` in a script can hide one `</script>`. */
function rawTextEnd(html: string, tag: string, from: number): number {
  if (tag === "plaintext") return -1;
  const boundary = `(?=[${SPACE}/>])`;
  if (tag !== "script") {
    const end = new RegExp(`</${tag}${boundary}`, "gi");
    end.lastIndex = from;
    return end.exec(html)?.index ?? -1;
  }
  const token = new RegExp(`<!--|-->|<(/?)script${boundary}`, "gi");
  token.lastIndex = from;
  let escaped = false;
  let double = false;
  for (let m = token.exec(html); m; m = token.exec(html)) {
    if (m[0] === "<!--") {
      escaped = true;
      token.lastIndex = m.index + 2; // `<!-->` ends the escape at once.
    } else if (m[0] === "-->") escaped = double = false;
    else if (m[1]) {
      if (!double) return m.index;
      double = false;
    } else if (escaped) double = true;
  }
  return -1;
}

/** What the parser sees of a text. It decides what is open afterwards. */
type Text = "none" | "newline" | "space" | "other";

/** `raw`: without character references (CDATA). */
function readText(text: string, raw: boolean): Text {
  if (text.includes("\r")) text = text.replace(/\r\n?/g, "\n");
  // The parser drops U+0000.
  if (text.includes("\0")) text = text.replaceAll("\0", "");
  if (!text) return "none";
  if (NEWLINE.test(text)) return "newline";
  return ONLY_SPACE.test(raw || !text.includes("&") ? text : text.replace(SPACE_REFERENCE, " ")) ? "space" : "other";
}

/** What a variant has read of the input, by position, for the next one. */
interface Read {
  tags: Map<number, Tag | undefined>;
  texts: Map<number, Text>;
}

/** The tag that starts at `at`, or `undefined` if none does. */
function readTag(html: string, at: number): Tag | undefined {
  TAG.lastIndex = at;
  const match = TAG.exec(html);
  if (!match) return undefined;
  const isEnd = match[0][1] === "/";
  const name = lower(match[0].slice(isEnd ? 2 : 1));
  const attributes = new Map<string, string>();
  let count = 0;
  let cut = true;
  let selfClosing = false;
  ATTRIBUTE.lastIndex = TAG.lastIndex;
  for (let part = ATTRIBUTE.exec(html); part; part = ATTRIBUTE.exec(html)) {
    if (part[1] === undefined) {
      cut = false;
      selfClosing = part[0].endsWith("/>");
      break;
    }
    count++;
    const attribute = lower(part[1]);
    if (!attributes.has(attribute)) attributes.set(attribute, part[2] ?? part[3] ?? part[4] ?? "");
  }
  const end = cut ? html.length : ATTRIBUTE.lastIndex;
  let key = name;
  let names = name;
  let unclear = false;
  if (!isEnd && FORMATTING.has(name) && count) {
    key += [...attributes]
      .map((pair) => JSON.stringify(pair))
      .sort()
      .join("");
    names = [name, ...[...attributes.keys()].sort()].join(" ").replace(REPLACED, "\ufffd");
    unclear = REWRITTEN.test(html.slice(at, end));
  }
  return { name, isEnd, attributes, count, selfClosing, cut, end, length: end - at, key, names, unclear };
}

/** Stops soon after `cost` is over `limit`. `read` is shared between the variants of one input. */
export function countVariant(html: string, limit: number, variant: ParserVariant, { tags, texts }: Read = { tags: new Map(), texts: new Map() }): ParseCount {
  const counter = new Counter(variant);
  const rootAttributes = new Set<string>();
  let maxAttributes = 0;
  const result = (): ParseCount => {
    counter.position = html.length;
    counter.finish();
    return { elements: counter.elements, cost: counter.cost, attributes: maxAttributes };
  };
  let at = 0;
  let textFrom = 0;
  const flushText = (to: number, raw = false): void => {
    if (to <= textFrom) return;
    const key = textFrom * (html.length + 1) + to;
    let text = texts.get(key);
    if (!text) texts.set(key, (text = readText(html.slice(textFrom, to), raw)));
    counter.text(text, textFrom);
    if (counter.uncertain) counter.addWorstCase("");
  };
  while (counter.cost <= limit) {
    at = html.indexOf("<", at);
    if (at === -1) break;
    let token = tags.get(at);
    if (!token && !tags.has(at)) tags.set(at, (token = readTag(html, at)));
    if (!token) {
      const next = html[at + 1];
      let end: number;
      if (html.startsWith("<!--", at)) {
        COMMENT_END.lastIndex = at + 4;
        const short = /^-?>/.exec(html.slice(at + 4, at + 6));
        end = short ? at + 4 + short[0].length : COMMENT_END.exec(html) ? COMMENT_END.lastIndex : 0;
      } else if (html.startsWith("<![CDATA[", at) && counter.allowsCdata) {
        flushText(at);
        // Text, whatever is in it.
        textFrom = at + 9;
        end = html.indexOf("]]>", textFrom);
        flushText(end === -1 ? html.length : end, true);
        textFrom = at;
        end = end === -1 ? 0 : end + 3;
      } else if (next === "!" || next === "?" || (next === "/" && at + 2 < html.length)) {
        end = html.indexOf(">", at + 2) + 1;
      } else {
        at++; // Text.
        continue;
      }
      flushText(at);
      if (!end) return result();
      textFrom = at = end;
      continue;
    }
    flushText(at);
    textFrom = html.length;
    const { name: tag, isEnd, attributes, count } = token;
    if (count > maxAttributes) maxAttributes = count;
    if (token.cut) return result();
    if (tag === "html" || tag === "body") {
      // The attributes of every one of these tags end up on the same element.
      for (const name of attributes.keys()) rootAttributes.add(name);
      maxAttributes = Math.max(maxAttributes, rootAttributes.size);
    }
    counter.position = at;
    at = textFrom = token.end;
    if (isEnd) {
      counter.end(tag);
      if (counter.uncertain) counter.addWorstCase(tag);
      continue;
    }
    counter.start(token);
    if (counter.uncertain) counter.addWorstCase(tag);
    if (counter.rawElement) {
      // Text after `<plaintext>` is ordinary text for the parser, which reopens formatting elements for it.
      if (tag === "plaintext" && at < html.length) counter.text("other", at);
      at = rawTextEnd(html, counter.rawElement.name, at);
      textFrom = at === -1 ? html.length : at; // Text in there reopens nothing; the end tag is next.
      if (at === -1) break;
    }
  }
  if (counter.cost <= limit) flushText(html.length);
  return result();
}

const CURRENT: ParserVariant = { engine: "blink", oldSelect: false, oldAdoption: false, rawNoscript: false, oldCommand: false, oldCdata: false, page: false };

/** The highest counts of every variant that can matter for `html`. Stops soon after `cost` is over `limit`. */
export function countParsed(html: string, limit: number): ParseCount {
  // Which of the differences can matter for this input, in every combination: a browser can have several of them.
  const select = /<select/i.test(html);
  const noscript = /<noscript/i.test(html);
  const bodyEnd = html.search(/<\/(?:body|html)/i);
  const page = bodyEnd !== -1 && /<[a-z]/i.test(html.slice(bodyEnd));
  const variants: ParserVariant[] = [CURRENT, { ...CURRENT, oldAdoption: true }, { ...CURRENT, engine: "gecko" }];
  if (/<form[^]*<form/i.test(html)) variants.push({ ...CURRENT, engine: "webkit" });
  const add = (when: boolean, change: Partial<ParserVariant>, to: (variant: ParserVariant) => boolean): void => {
    if (when) variants.push(...variants.filter(to).map((variant) => ({ ...variant, ...change })));
  };
  // Chromium had the older `<select>` only together with the older adoption agency.
  add(select, { oldSelect: true }, ({ engine, oldAdoption }) => engine !== "blink" || oldAdoption);
  add(noscript, { rawNoscript: true }, ({ engine }) => engine === "gecko");
  add(/<command/i.test(html), { oldCommand: true }, ({ engine, oldAdoption }) => engine === "blink" && oldAdoption);
  add(html.includes("<![CDATA["), { oldCdata: true }, ({ engine }) => engine === "blink");
  add(page, { page: true }, ({ engine }) => engine !== "gecko");
  const max: ParseCount = { elements: 0, cost: 0, attributes: 0 };
  const read: Read = { tags: new Map(), texts: new Map() };
  for (const variant of variants) {
    const count = countVariant(html, limit, variant, read);
    max.elements = Math.max(max.elements, count.elements);
    max.cost = Math.max(max.cost, count.cost);
    max.attributes = Math.max(max.attributes, count.attributes);
    if (max.cost > limit) break;
  }
  return max;
}
