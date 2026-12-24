const LT = 0x3c;
const GT = 0x3e;
const SLASH = 0x2f;
const EQUALS = 0x3d;
const DOUBLE_QUOTE = 0x22;
const SINGLE_QUOTE = 0x27;

function isSpace(code: number): boolean {
  return code === 0x20 || code === 0x0a || code === 0x09 || code === 0x0d || code === 0x0c;
}

function isAsciiAlpha(code: number): boolean {
  const lower = code | 0x20;
  return lower >= 0x61 && lower <= 0x7a;
}

/**
 * The most attributes that any one tag in `html` can have, whichever way a parser reads it: never fewer than the
 * parser finds, sometimes more. Duplicate names count (the parser compares them before dropping them), and so do the
 * attributes of end tags (parsed, then ignored).
 *
 * Which `<` starts a tag depends on context a scan does not have (comments, `<title>`, `<plaintext>`, an attribute
 * value), but what follows a tag start does not: from there the HTML tokenizer's tag states depend on the next
 * character only. So every `<` or `</` before a letter is taken as a tag start, and all of those readings are followed
 * at once. Two readings in the same state behave the same from then on, so only the higher count of the two is kept.
 * That makes it one pass with eight numbers, not one pass per `<`. Each number is the attribute count of the best
 * reading in that state, or -1 when there is none.
 */
export function maxAttributesInOneTag(html: string): number {
  let max = 0;
  let tagName = -1;
  let beforeName = -1; // also "self-closing start tag" and "after attribute value (quoted)", which act alike here
  let name = -1;
  let afterName = -1;
  let beforeValue = -1;
  let doubleQuoted = -1;
  let singleQuoted = -1;
  let unquoted = -1;

  for (let i = html.indexOf("<"); i !== -1 && i < html.length; i++) {
    const code = html.charCodeAt(i);

    if (code === GT) {
      // Ends the tag in every state but the quoted values.
      tagName = beforeName = name = afterName = beforeValue = unquoted = -1;
      if (doubleQuoted === -1 && singleQuoted === -1) {
        const next = html.indexOf("<", i);
        if (next === -1) break;
        i = next - 1;
      }
      continue;
    }

    if (isSpace(code)) {
      beforeName = Math.max(beforeName, tagName, unquoted);
      afterName = Math.max(afterName, name);
      tagName = name = unquoted = -1;
      continue;
    }

    if (code === SLASH) {
      beforeName = Math.max(beforeName, tagName, name, afterName);
      tagName = name = afterName = -1;
      unquoted = Math.max(unquoted, beforeValue);
      beforeValue = -1;
      continue;
    }

    // Everything below starts a new attribute name in these two states ("=" only in the first).
    let started = beforeName === -1 ? -1 : beforeName + 1;
    beforeName = -1;

    if (code === EQUALS) {
      // `a=`: on to the value. In "before value" a second "=" is the value's first character.
      unquoted = Math.max(unquoted, beforeValue);
      beforeValue = Math.max(name, afterName);
      name = started;
      afterName = -1;
    } else {
      if (afterName !== -1) started = Math.max(started, afterName + 1);
      afterName = -1;
      name = Math.max(name, started);
      if (code === DOUBLE_QUOTE) {
        beforeName = doubleQuoted;
        doubleQuoted = beforeValue;
      } else if (code === SINGLE_QUOTE) {
        beforeName = singleQuoted;
        singleQuoted = beforeValue;
      } else {
        unquoted = Math.max(unquoted, beforeValue);
      }
      beforeValue = -1;
    }
    if (started > max) max = started;

    if (code === LT) {
      const next = html.charCodeAt(i + 1); // NaN at the end
      if (isAsciiAlpha(next === SLASH ? html.charCodeAt(i + 2) : next)) {
        // The new reading begins at the tag name; for an end tag that is one character further on, and the "/" in
        // between would move it out of the tag name state, so it is entered there directly.
        if (next === SLASH) {
          // The other readings still see the "/".
          beforeName = Math.max(beforeName, tagName, name, afterName);
          unquoted = Math.max(unquoted, beforeValue);
          name = afterName = beforeValue = -1;
          i++;
          tagName = 0;
        } else {
          tagName = Math.max(tagName, 0);
        }
      }
    }
  }
  return max;
}
