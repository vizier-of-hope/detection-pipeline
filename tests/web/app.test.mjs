// Runs the real dettools/web/static/app.js against a small stand-in for the browser.
// Run: node --test tests/web/app.test.mjs   (pytest runs it too, through tests/test_web.py)
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const SOURCE = readFileSync(new URL("../../dettools/web/static/app.js", import.meta.url), "utf8");

class FakeNode {
  constructor(tag) {
    Object.assign(this, { tag, childNodes: [], listeners: {}, attrs: {}, dataset: {}, style: {}, hidden: false, inert: false, value: "", tabIndex: 0 });
    const names = new Set();
    this.classList = {
      add: (n) => names.add(n), remove: (n) => names.delete(n), contains: (n) => names.has(n),
      toggle: (n, on) => { (on ?? !names.has(n)) ? names.add(n) : names.delete(n); },
    };
  }
  get children() { return this.childNodes.filter((c) => typeof c !== "string"); }
  get textContent() { return this.childNodes.map((c) => (typeof c === "string" ? c : c.textContent)).join(""); }
  set textContent(text) { this.childNodes = text === "" ? [] : [String(text)]; }
  append(...nodes) { this.childNodes.push(...nodes.map((n) => (n instanceof FakeNode ? n : String(n)))); }
  replaceChildren(...nodes) { this.childNodes = []; this.append(...nodes); }  // like a browser, null becomes "null"
  setAttribute(k, v) { this.attrs[k] = String(v); if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  getAttribute(k) { return this.attrs[k] ?? null; }
  addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); }
  fire(type) { return Promise.all((this.listeners[type] ?? []).map((fn) => fn({ target: this, currentTarget: this, preventDefault() {} }))); }
  focus() {}
}

const TARGETS = [
  { key: "splunk", siem: "Splunk", language: "SPL" },
  { key: "splunk_cloudtrail", siem: "Splunk (AWS CloudTrail)", language: "SPL" },
];
const rule = (id, title, product) => ({
  id, title, status: "test", level: "high", path: `rules/${id}.yml`, logsource: `${product} / x`, tags: [],
  coverage: { splunk: "ok", splunk_cloudtrail: "na" }, gaps: {}, tests: { passed: 1, total: 1 },
});
const RULES = [rule("a", "Alpha rule", "windows"), rule("b", "Beta rule", "windows"), rule("c", "Gamma rule", "aws")];

// Answers the way the server does. A draft that contains "BROKEN" does not compile.
function respond(path, body) {
  if (path === "/api/overview") return { targets: TARGETS, rules: RULES };
  if (path.startsWith("/api/rule?id=")) return { yaml: `title: rule ${path.at(-1)}` };
  if (path === "/api/translate") {
    return body.yaml.includes("BROKEN")
      ? { ok: false, error: "bad" }
      : { ok: true, queries: { splunk: { status: "ok", query: `query for ${body.yaml}` }, splunk_cloudtrail: { status: "na" } } };
  }
  if (path === "/api/evaluate") return { ok: true, results: [{ name: "one", outcome: "no_match", passed: false, kind: "true_positive" }] };
  if (path === "/api/fieldmap") {
    return { targets: TARGETS, logsources: [{ title: "process_creation", targets: ["splunk"], rows: [{ field: "Image", cells: { splunk: ["Image"] } }] }] };
  }
  throw new Error(`unexpected request ${path}`);
}

const settle = () => new Promise((r) => setTimeout(r, 20));

async function open(view, saved = {}) {
  const nodes = new Map(), storage = new Map(Object.entries(saved));
  const get = (sel) => { if (!nodes.has(sel)) nodes.set(sel, new FakeNode(sel)); return nodes.get(sel); };
  for (const [tab, panel] of [["#tab-queries", "panel-queries"], ["#tab-events", "panel-events"]]) get(tab).setAttribute("aria-controls", panel);
  const context = vm.createContext({
    Node: FakeNode, console, setTimeout: (fn) => setTimeout(fn, 0), clearTimeout, encodeURIComponent,
    document: {
      querySelector: get, querySelectorAll: () => [], createElement: (t) => new FakeNode(t),
      createTextNode: (t) => { const n = new FakeNode("#text"); n.textContent = t; return n; }, addEventListener() {}, activeElement: null,
    },
    window: { addEventListener() {} }, location: { hash: `#${view}` }, navigator: {},
    localStorage: { getItem: (k) => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, v) },
    fetch: async (path, opts) => {
      if (context.offline) throw new TypeError("Failed to fetch");
      return { ok: true, status: 200, json: async () => respond(path, opts?.body && JSON.parse(opts.body)) };
    },
  });
  vm.runInContext(SOURCE, context);
  await settle();
  const page = {
    $: get, storage, context, run: (code) => vm.runInContext(code, context),
    async type(text) { get("#draft").value = text; await get("#draft").fire("input"); await settle(); },
    async load(id) { get("#load-rule").value = id; await get("#load-rule").fire("change"); await settle(); },
    async restore() { await get("#restore-draft").fire("click"); await settle(); },
  };
  return page;
}

test("loading a rule keeps your draft, and Restore brings it back", async () => {
  const p = await open("workbench");
  assert.equal(p.$("#restore-draft").hidden, true);
  await p.type("title: mine");
  await p.load("a");
  assert.equal(p.$("#draft").value, "title: rule a");
  assert.equal(p.$("#restore-draft").hidden, false);
  await p.load("b");  // an unedited rule is not a draft, so it must not push yours out
  await p.restore();
  assert.equal(p.$("#draft").value, "title: mine");
  assert.equal(p.$("#restore-draft").hidden, true);
});

test("several drafts are all kept, and survive a reload", async () => {
  const p = await open("workbench");
  await p.type("title: first");
  await p.load("a");
  await p.type("title: second");
  await p.load("b");
  const again = await open("workbench", Object.fromEntries(p.storage));
  const seen = new Set();
  for (let i = 0; i < 2; i++) { await again.restore(); seen.add(again.$("#draft").value); }
  assert.deepEqual([...seen].sort(), ["title: first", "title: second"]);
});

test("Open in workbench keeps a draft saved in an earlier session", async () => {
  const p = await open("coverage", { draft: "title: from last week" });
  p.run('openInWorkbench("title: rule a")');
  await settle();
  assert.equal(p.$("#draft").value, "title: rule a");
  await p.restore();
  assert.equal(p.$("#draft").value, "title: from last week");
});

test("queries from an earlier draft can't be copied once the draft is invalid", async () => {
  const p = await open("workbench");
  await p.type("title: good");
  assert.equal(p.$("#query-list").inert, false);
  await p.type("title: BROKEN");
  assert.equal(p.$("#query-list").inert, true);
  assert.equal(p.$("#stale-note").hidden, false);
  await p.type("title: good again");
  assert.equal(p.$("#query-list").inert, false);
  assert.equal(p.$("#stale-note").hidden, true);
  assert.match(p.$("#query-list").textContent, /query for title: good again/);
  p.context.offline = true;
  await p.type("title: unsent");
  assert.equal(p.$("#query-list").inert, true);
});

test("event results are cleared when the draft or the events change", async () => {
  const p = await open("workbench");
  await p.$("#run-events").fire("click");
  assert.match(p.$("#event-results").textContent, /Should match: one \(got no match\)/);
  await p.type("title: changed");
  assert.equal(p.$("#event-results").textContent, "");
  await p.$("#run-events").fire("click");
  await p.$("#events").fire("input");
  assert.equal(p.$("#event-results").textContent, "");
});

test("the field map leaves out targets that cover another logsource, and says so", async () => {
  const p = await open("fieldmap");
  assert.doesNotMatch(p.$("#fieldmap").textContent, /CloudTrail/);
  assert.match(p.$("#fieldmap").textContent, /Splunk SPL/);
  assert.match(p.$("#fm-note").textContent, /cover other logsources: Splunk \(AWS CloudTrail\) SPL/);
});

test("the rule filter hides empty groups and says when nothing matches", async () => {
  const p = await open("coverage");
  const heads = () => p.run("matrixGroups.filter((g) => !g.head.hidden).length");
  const filter = async (q) => { p.$("#rule-filter").value = q; await p.$("#rule-filter").fire("input"); };
  assert.equal(heads(), 2);
  await filter("gamma");
  assert.equal(heads(), 1);
  assert.equal(p.$("#no-rules").textContent, "");
  await filter("nothing like this");
  assert.equal(heads(), 0);
  assert.match(p.$("#no-rules").textContent, /No rules match "nothing like this"/);
  await filter("");
  assert.equal(heads(), 2);
});
