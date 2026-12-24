// `npm run bench`: how long one sanitizeToFragment() call takes in a real browser, per engine, kind of markup
// and amount of markup (safe-fragment#5). `maxMarkupCount`'s default (6,500) was set from these numbers.
// Not part of `npm test` or CI: wall-clock times are for reading, not for asserting.
//
//   npm run bench                                      # Chromium, Firefox and WebKit, 2,500 to 20,000 "<"
//   npm run bench -- --browsers chromium               # default: SF_BROWSERS, else all three
//   npm run bench -- --counts 10000,40000 --runs 5     # amounts of "<", and calls per row (the median is shown)
//   npm run bench -- --profile ui-v1 --json
//
// Sizes are given as the number of "<" in the input, which is what `maxMarkupCount` counts.
// The dompurify rows in a browser that has setHTML remove it from that page first.
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { cpus } from "node:os";
import * as playwright from "playwright";

const args = process.argv.slice(2);
const flag = (name) => (args.includes(`--${name}`) ? args[args.indexOf(`--${name}`) + 1] : undefined);
const list = (text) => text.split(",").map((part) => part.trim());

const browsers = list(flag("browsers") ?? process.env.SF_BROWSERS ?? "chromium,firefox,webkit");
const counts = list(flag("counts") ?? "2500,5000,6500,10000,20000").map(Number);
const runs = Number(flag("runs") ?? 3);
const profile = flag("profile") ?? "article-v1";

/** One unit of each kind, and how many "<" it holds. Every unit but the first is removed by article-v1. */
const KINDS = {
  "kept: <p>x</p>": { unit: "<p>x</p>", per: 2 },
  "unwrapped: <blink>x</blink>": { unit: "<blink>x</blink>", per: 2 },
  "unwrapped, nested: <blink>": { unit: "<blink>", per: 1 },
  "unwrapped, no end tag: <input>": { unit: "<input>", per: 1 },
  "dropped with content: <object>x</object>": { unit: "<object>x</object>", per: 2 },
  "dropped, no end tag: <embed>": { unit: "<embed>", per: 1 },
  "comment: <!--x-->": { unit: "<!--x-->", per: 1 },
};

const FILES = {
  "/dist/index.js": new URL("../dist/index.js", import.meta.url),
  "/dompurify.js": new URL("../node_modules/dompurify/dist/purify.es.mjs", import.meta.url),
};
const PAGE = `<!doctype html><title>bench</title><script type="importmap">{"imports":{"dompurify":"/dompurify.js"}}</script>`;

const server = createServer(async (request, response) => {
  const file = FILES[request.url];
  if (request.url !== "/" && !file) return response.writeHead(404).end();
  response.setHeader("content-type", file ? "text/javascript" : "text/html");
  response.end(file ? await readFile(file) : PAGE);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const origin = `http://127.0.0.1:${server.address().port}/`;

/** Runs in the page. */
async function measure({ unit, repeat, runs, profile }) {
  const { sanitizeToFragment } = await import("/dist/index.js");
  await sanitizeToFragment("<p>warm up</p>", { profile });
  const html = unit.repeat(repeat);
  const times = [];
  let engine;
  for (let i = 0; i < runs; i++) {
    const start = performance.now();
    const { report } = await sanitizeToFragment(html, { profile, maxMarkupCount: Infinity });
    times.push(performance.now() - start);
    engine = report.engine;
  }
  times.sort((a, b) => a - b);
  return { ms: Math.round(times[Math.floor(times.length / 2)]), length: html.length, engine };
}

const results = [];
try {
  for (const name of browsers) {
    const browser = await playwright[name].launch();
    const version = browser.version();
    const probe = await browser.newPage();
    const hasNative = await probe.evaluate(() => "setHTML" in Element.prototype);
    await probe.close();
    for (const engine of hasNative ? ["native", "dompurify"] : ["dompurify"]) {
      for (const [kind, { unit, per }] of Object.entries(KINDS)) {
        for (const count of counts) {
          const page = await browser.newPage();
          // In every frame, so the parse realm's iframe has no setHTML either.
          if (engine === "dompurify") await page.addInitScript(() => delete Element.prototype.setHTML);
          await page.goto(origin);
          const row = await page.evaluate(measure, { unit, repeat: Math.round(count / per), runs, profile });
          if (row.engine !== engine) throw new Error(`expected the ${engine} engine in ${name}, got ${row.engine}`);
          results.push({ browser: name, version, engine, kind, count, length: row.length, ms: row.ms });
          await page.close();
        }
      }
    }
    await browser.close();
  }
} finally {
  server.close();
}

if (args.includes("--json")) {
  console.log(JSON.stringify({ cpu: cpus()[0]?.model, node: process.version, profile, runs, results }, null, 2));
} else {
  console.log(`${cpus()[0]?.model}, profile ${profile}, median of ${runs}, milliseconds per call\n`);
  for (const group of new Set(results.map((r) => `${r.browser} ${r.version}, ${r.engine}`))) {
    const rows = results.filter((r) => `${r.browser} ${r.version}, ${r.engine}` === group);
    console.log(`${group.padEnd(42)}${counts.map((c) => `${c} "<"`.padStart(12)).join("")}`);
    for (const kind of Object.keys(KINDS)) {
      const cells = counts.map((count) => String(rows.find((r) => r.kind === kind && r.count === count).ms).padStart(12));
      console.log(`  ${kind.padEnd(40)}${cells.join("")}`);
    }
    console.log();
  }
}
