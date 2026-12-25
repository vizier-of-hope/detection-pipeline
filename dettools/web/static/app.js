"use strict";
// Detection workbench front end. No framework: every node is built with el(), and all text goes
// through textContent, so rule content and pasted YAML can never inject markup.

const $ = (sel) => document.querySelector(sel);

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  };
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({ error: `Server returned ${res.status}` }));
  if (!res.ok && !data.busy) throw new Error(data.error || `Server returned ${res.status}`);
  return data;
}

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove("show"), 1800);
}

async function copy(text, what) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`Copied ${what}`);
  } catch {
    toast("Copy failed: your browser blocked clipboard access");
  }
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* private mode */ } },
};

// ------------------------------------------------------------------ targets

const VENDOR = [
  [/^splunk/, "Splunk"], [/^elastic/, "Elastic"], [/^(microsoft|sentinel)/, "Microsoft"],
  [/^crowdstrike/, "CrowdStrike"], [/^secops/, "Google SecOps"],
];
const PRODUCT_NAMES = { aws: "AWS", gcp: "Google Cloud", m365: "Microsoft 365", azure: "Azure", macos: "macOS", okta: "Okta" };
const vendorOf = (t) => (VENDOR.find(([re]) => re.test(t.key)) || [null, t.siem])[1];
function shortLabel(t) {
  const qualifier = (t.siem.match(/\(([^)]+)\)/) || [])[1];
  return qualifier ? `${t.language} (${qualifier})` : t.language;
}
function orderTargets(targets) {
  const groups = new Map();
  for (const t of targets) {
    const v = vendorOf(t);
    if (!groups.has(v)) groups.set(v, []);
    groups.get(v).push(t);
  }
  return [...groups.entries()];
}

const CELL = {
  ok: { glyph: "✓", word: "converts" },
  gap: { glyph: "!", word: "gap" },
  na: { glyph: "", word: "not for this logsource" },
};
const cell = (status, label) => el("span", { class: `cell ${status}`, role: "img", "aria-label": label }, CELL[status]?.glyph ?? "");

// ------------------------------------------------------------------ views

const views = ["coverage", "workbench", "fieldmap", "agents", "gates"];
const loaded = new Set();

function show(view) {
  if (!views.includes(view)) view = "coverage";
  for (const v of views) $(`#view-${v}`).hidden = v !== view;
  document.querySelectorAll(".rail a").forEach((a) => {
    if (a.dataset.view === view) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  if (!loaded.has(view)) {
    loaded.add(view);
    ({ coverage: loadCoverage, workbench: initWorkbench, fieldmap: loadFieldMap, agents: loadAgents, gates: () => {} })[view]();
  }
}
window.addEventListener("hashchange", () => show(location.hash.slice(1)));

// ------------------------------------------------------------------ coverage

let overviewData = null;
let matrixGroups = [];  // [{ head, rows }], one per product, for the filter

async function getOverview() {
  if (!overviewData) overviewData = await api("/api/overview");
  return overviewData;
}

async function loadCoverage() {
  const summary = $("#coverage-summary");
  try {
    const data = await getOverview();
    renderMatrix(data);
    const gaps = data.rules.reduce((n, r) => n + Object.keys(r.gaps).length, 0);
    const failing = data.rules.filter((r) => r.tests.passed < r.tests.total).length;
    summary.textContent =
      `${plural(data.rules.length, "rule")} compiled for ${plural(data.targets.length, "target")}. ` +
      (gaps ? `${plural(gaps, "conversion gap")}, each with its reason. ` : "No conversion gaps. ") +
      (failing ? `${plural(failing, "rule")} fail their own test events.` : "Every rule passes its test events.");
  } catch (err) {
    summary.textContent = `Couldn't compile the rules: ${err.message}`;
    summary.classList.add("err");
  }
}

function renderMatrix(data) {
  const table = $("#matrix");
  table.replaceChildren();
  const groups = orderTargets(data.targets);
  const flat = groups.flatMap(([, ts]) => ts);

  const vendorRow = el("tr", { class: "vendor-row" }, el("th", { class: "first-col", scope: "col" }, ""));
  for (const [vendor, ts] of groups) vendorRow.append(el("th", { colspan: ts.length, scope: "colgroup" }, vendor));
  const langRow = el("tr", { class: "lang-row" }, el("th", { class: "first-col", scope: "col" }, "Rule"));
  for (const t of flat) {
    langRow.append(el("th", { scope: "col", title: `${t.siem}: ${t.language}${t.required ? " (required: a gap fails the build)" : ""}` },
      t.required ? el("span", { class: "req-dot", "aria-label": "required" }) : null,
      el("span", { class: "lang-label" }, shortLabel(t))));
  }
  table.append(el("thead", {}, vendorRow, langRow));

  const body = el("tbody");
  matrixGroups = [];
  const byProduct = new Map();
  for (const r of data.rules) {
    const product = r.logsource.split(" / ")[0] || "other";
    if (!byProduct.has(product)) byProduct.set(product, []);
    byProduct.get(product).push(r);
  }
  for (const [product, rules] of byProduct) {
    const name = PRODUCT_NAMES[product] || `${product[0].toUpperCase()}${product.slice(1)}`;
    const head = el("tr", { class: "group" }, el("th", { colspan: flat.length + 1, scope: "rowgroup" },
      `${name} (${rules.length})`));
    const rows = rules.map((r) => ruleRow(r, flat));
    matrixGroups.push({ head, rows });
    body.append(head, ...rows);
  }
  table.append(body);
}

function ruleRow(r, targets) {
  const testsOk = r.tests.total > 0 && r.tests.passed === r.tests.total;
  const btn = el("button", { class: "rule-btn", onclick: () => openRule(r.id, row) },
    el("span", { class: "t" }, r.title),
    el("span", { class: "m" },
      el("span", { class: `level ${r.level}` }, r.level), " ", r.status, ", ",
      el("span", { class: testsOk ? "tests-ok" : "tests-bad" },
        r.tests.total ? `${r.tests.passed}/${r.tests.total} test events pass` : "no test events")));
  const row = el("tr", { class: "rule", "data-search": [r.title, r.logsource, r.path, ...r.tags].join(" ").toLowerCase() },
    el("td", { class: "first-col" }, btn));
  for (const t of targets) {
    const status = r.coverage[t.key];
    const label = `${t.siem} ${t.language}: ${CELL[status].word}`;
    row.append(el("td", { class: "c", title: status === "gap" ? `${label}. ${r.gaps[t.key]}` : label }, cell(status, label)));
  }
  return row;
}

$("#rule-filter").addEventListener("input", (e) => {
  const q = e.target.value.trim().toLowerCase();
  let shown = 0;
  for (const { head, rows } of matrixGroups) {
    for (const tr of rows) tr.hidden = q !== "" && !tr.dataset.search.includes(q);
    const visible = rows.filter((tr) => !tr.hidden).length;
    head.hidden = visible === 0;
    shown += visible;
  }
  $("#no-rules").textContent = shown || !matrixGroups.length ? "" : `No rules match "${e.target.value.trim()}".`;
});

// ------------------------------------------------------------------ drawer

let lastFocus = null;

async function openRule(id, row) {
  lastFocus = document.activeElement;
  document.querySelectorAll("tr.rule.selected").forEach((tr) => tr.classList.remove("selected"));
  row?.classList.add("selected");
  const drawer = $("#drawer"), bodyEl = $("#drawer-body");
  $("#drawer-title").textContent = "Loading…";
  bodyEl.replaceChildren();
  drawer.hidden = false;
  try {
    const [d, ov] = await Promise.all([api(`/api/rule?id=${encodeURIComponent(id)}`), getOverview()]);
    $("#drawer-title").textContent = d.title;
    bodyEl.replaceChildren(...ruleDetail(d, ov.targets));
  } catch (err) {
    $("#drawer-title").textContent = "Couldn't load this rule";
    bodyEl.replaceChildren(el("p", {}, err.message));
  }
  $("#drawer-close").focus();
}

function closeDrawer() {
  $("#drawer").hidden = true;
  document.querySelectorAll("tr.rule.selected").forEach((tr) => tr.classList.remove("selected"));
  lastFocus?.focus();
}
$("#drawer-close").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#drawer").hidden) closeDrawer(); });

// A test event with a known right answer: from the repo's fixtures, or pasted in the workbench.
function caseRow(c) {
  const got = c.passed ? "" : ` (got ${c.outcome.replace("_", " ")}${c.detail ? `: ${c.detail}` : ""})`;
  return el("li", {}, cell(c.passed ? "ok" : "gap", c.passed ? "passes" : "fails"),
    el("span", {}, `${c.kind === "true_positive" ? "Should match" : "Should not match"}: ${c.name}${got}`));
}

function ruleDetail(d, targets) {
  const parts = [];
  parts.push(el("div", {},
    el("p", { class: "meta" }, d.path),
    d.description ? el("p", {}, d.description) : null,
    el("div", { class: "row-actions" },
      el("button", { class: "btn small", onclick: () => openInWorkbench(d.yaml) }, "Open in workbench"),
      el("button", { class: "btn small", onclick: () => copy(d.yaml, "rule YAML") }, "Copy rule YAML"))));

  const cases = d.cases.length
    ? el("ul", { class: "cases" }, d.cases.map(caseRow))
    : el("p", { class: "meta" }, `No fixture at ${d.fixture_path}.`);
  parts.push(el("section", {}, el("h3", {}, "Test events"), cases));

  const order = { ok: 0, gap: 1, na: 2 };
  const ts = [...targets].sort((a, b) => order[d.queries[a.key].status] - order[d.queries[b.key].status]);
  parts.push(el("section", {}, el("h3", {}, "Queries"),
    el("div", { class: "query-list" }, ts.map((t) => queryBlock(t, d.queries[t.key], false)))));
  parts.push(el("details", { class: "q" }, el("summary", {}, el("span", { class: "name" }, "Rule source")),
    el("div", { class: "q-body" }, el("pre", { class: "code-block" }, d.yaml))));
  return parts;
}

function queryBlock(t, q, open) {
  const label = `${t.siem} ${t.language}: ${CELL[q.status].word}`;
  const body = el("div", { class: "q-body" });
  if (q.status === "ok") {
    body.append(el("pre", { class: "code-block" }, q.query),
      el("div", { class: "row-actions" }, el("button", { class: "btn small", onclick: () => copy(q.query, `${t.language} query`) }, "Copy query")));
  } else if (q.status === "gap") {
    body.append(el("p", { class: "gap-reason" }, q.error));
  } else {
    body.append(el("p", { class: "caveat" }, "Not compiled: this target covers a different logsource."));
  }
  if (q.caveat && q.status !== "na") body.append(el("p", { class: "caveat" }, q.caveat));
  return el("details", { class: "q", open: open && q.status !== "na" },
    el("summary", {}, cell(q.status, label), el("span", { class: "name" }, t.siem), el("span", { class: "lang" }, t.language)),
    body);
}

// ------------------------------------------------------------------ workbench

const TEMPLATE = `title: New detection
id: 00000000-0000-4000-8000-000000000000
status: experimental
description: What behaviour this detects and why it matters.
author: Detection Engineering Team
date: 2026-10-18
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\\powershell.exe'
    - OriginalFileName: 'PowerShell.EXE'
  selection_cli:
    CommandLine|contains|windash: ' -enc '
  condition: all of selection_*
falsepositives:
  - Management agents that launch encoded scripts
level: medium
`;
const EVENTS_TEMPLATE = `- name: encoded command
  event:
    Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
    CommandLine: 'powershell.exe -nop -enc SQBFAFgA'
- name: plain script
  event:
    Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
    CommandLine: 'powershell.exe -File C:\\scripts\\backup.ps1'
`;

let translateTimer = null, translateSeq = 0;

// Loading a rule replaces the editor's text. Anything you typed is kept first, so it can come back.
const MAX_KEPT = 10;
let loadedText = "";  // what the workbench last put in the editor
let keptDrafts = [];  // your own drafts that were replaced, newest last

const isEdited = () => $("#draft").value.trim() !== "" && $("#draft").value !== loadedText;

function setKept(drafts) {
  keptDrafts = drafts.slice(-MAX_KEPT);
  store.set("kept-drafts", JSON.stringify(keptDrafts));
  const btn = $("#restore-draft");
  btn.hidden = !keptDrafts.length;
  btn.textContent = keptDrafts.length > 1 ? `Restore my draft (${keptDrafts.length})` : "Restore my draft";
}

function readKept() {
  try {
    const saved = JSON.parse(store.get("kept-drafts"));
    return Array.isArray(saved) ? saved.filter((d) => typeof d === "string") : [];
  } catch { return []; }
}

function draftChanged() {
  store.set("draft", $("#draft").value);
  $("#event-results").replaceChildren();  // they belong to the previous text
}

function replaceDraft(text) {
  if (isEdited()) setKept([...keptDrafts, $("#draft").value]);
  $("#draft").value = text;
  loadedText = $("#draft").value;  // read back, because the browser normalises line endings
  store.set("loaded", loadedText);
  draftChanged();
  translate();
}

// Brings back the newest kept draft. If the editor holds edits too, they join the queue, so
// pressing the button again goes through every draft and none is lost.
function restoreDraft() {
  const mine = keptDrafts.at(-1);
  if (mine === undefined) return;
  const rest = keptDrafts.slice(0, -1);
  setKept(isEdited() ? [$("#draft").value, ...rest] : rest);
  $("#draft").value = mine;
  draftChanged();
  translate();
  $("#draft").focus();
}

// Old queries stay visible while you fix a typo, but dimmed and impossible to copy.
function markStale(on) {
  const list = $("#query-list");
  const stale = on && list.children.length > 0;
  list.inert = stale;
  list.classList.toggle("stale", stale);
  $("#stale-note").hidden = !stale;
}

async function initWorkbench() {
  const draft = $("#draft"), events = $("#events");
  draft.value = store.get("draft") || TEMPLATE;
  events.value = store.get("events") || EVENTS_TEMPLATE;
  loadedText = store.get("loaded") ?? TEMPLATE;
  setKept(readKept());
  draft.addEventListener("input", () => { draftChanged(); scheduleTranslate(); });
  events.addEventListener("input", () => { store.set("events", events.value); $("#event-results").replaceChildren(); });
  $("#restore-draft").addEventListener("click", restoreDraft);
  draft.addEventListener("keydown", (e) => {
    if (e.key === "Tab" && !e.shiftKey && !e.ctrlKey) {  // two-space indent; Esc then Tab leaves the editor
      if (draft.dataset.escaped) { delete draft.dataset.escaped; return; }
      e.preventDefault();
      draft.setRangeText("  ", draft.selectionStart, draft.selectionEnd, "end");
      draft.dispatchEvent(new Event("input"));
    } else if (e.key === "Escape") draft.dataset.escaped = "1";
  });
  $("#run-events").addEventListener("click", runEvents);
  $("#load-rule").addEventListener("change", async (e) => {
    const choice = e.target.value;
    e.target.value = "";  // the editor is the source of truth once you start typing
    if (!choice) return;
    if (choice === "__blank") { replaceDraft(TEMPLATE); return; }
    try {
      replaceDraft((await api(`/api/rule?id=${encodeURIComponent(choice)}`)).yaml);
    } catch (err) {
      toast(`Couldn't load that rule: ${err.message}`);
    }
  });
  try {
    const ov = await getOverview();
    for (const r of ov.rules) $("#load-rule").append(el("option", { value: r.id }, r.title));
  } catch { /* the editor still works without the rule list */ }
  translate();
}

function openInWorkbench(yamlText) {
  closeDrawer();
  show("workbench");  // sets the editor up first, so a draft saved earlier is kept too
  location.hash = "#workbench";
  replaceDraft(yamlText);
}

function scheduleTranslate() {
  clearTimeout(translateTimer);
  translateTimer = setTimeout(translate, 400);
}

async function translate() {
  const seq = ++translateSeq, status = $("#draft-status");
  status.classList.remove("err");
  status.textContent = "Compiling…";
  try {
    const [res, ov] = await Promise.all([api("/api/translate", { yaml: $("#draft").value }), getOverview()]);
    if (seq !== translateSeq) return;  // a newer edit superseded this one
    if (!res.ok) {
      status.textContent = `Not valid Sigma yet: ${res.error}`;
      status.classList.add("err");
      markStale(true);
      return;
    }
    const qs = res.queries, counts = { ok: 0, gap: 0, na: 0 };
    Object.values(qs).forEach((q) => counts[q.status]++);
    status.textContent = `Compiled for ${plural(counts.ok, "target")}` + (counts.gap ? `, ${plural(counts.gap, "gap")}` : "") +
      (counts.na ? `. ${plural(counts.na, "target")} cover other logsources.` : ".");
    const order = { ok: 0, gap: 1, na: 2 };
    const ts = [...ov.targets].sort((a, b) => order[qs[a.key].status] - order[qs[b.key].status]);
    const applicable = ts.filter((t) => qs[t.key].status !== "na");
    const others = ts.filter((t) => qs[t.key].status === "na");
    $("#query-list").replaceChildren(
      ...applicable.map((t) => queryBlock(t, qs[t.key], true)),
      ...(others.length ? [el("p", { class: "caveat" }, `Not compiled for this logsource: ${others.map((t) => `${t.siem} ${t.language}`).join(", ")}.`)] : []));
    markStale(false);
  } catch (err) {
    if (seq !== translateSeq) return;
    status.textContent = `Couldn't compile the draft: ${err.message}`;
    status.classList.add("err");
    markStale(true);
  }
}

async function runEvents() {
  const list = $("#event-results"), btn = $("#run-events");
  btn.disabled = true;
  try {
    const res = await api("/api/evaluate", { yaml: $("#draft").value, events: $("#events").value });
    if (!res.ok) { list.replaceChildren(el("li", {}, cell("gap", "error"), res.error)); return; }
    list.replaceChildren(...res.results.map((r) => {
      if (r.kind) return caseRow(r);
      const status = r.outcome === "match" ? "ok" : r.outcome === "no_match" ? "na" : "gap";
      const words = { match: "Matches", no_match: "No match", unsupported: "Can't evaluate offline", invalid: "Invalid event" }[r.outcome];
      return el("li", {}, cell(status, words), el("span", {}, el("strong", {}, words), `: ${r.name}`, r.detail ? ` (${r.detail})` : ""));
    }));
  } catch (err) {
    list.replaceChildren(el("li", {}, cell("gap", "error"), err.message));
  } finally {
    btn.disabled = false;
  }
}

function initTabs() {
  const tabs = [$("#tab-queries"), $("#tab-events")];
  const select = (tab) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute("aria-selected", on);
      t.tabIndex = on ? 0 : -1;
      $(`#${t.getAttribute("aria-controls")}`).hidden = !on;
    }
    tab.focus();
  };
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => select(t));
    t.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") select(tabs[(i + (e.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length]);
    });
  });
}

// ------------------------------------------------------------------ field map

async function loadFieldMap() {
  const table = $("#fieldmap"), sel = $("#fm-logsource");
  table.replaceChildren(el("caption", { class: "meta" }, "Probing every pipeline. The first load takes a few seconds."));
  try {
    const data = await api("/api/fieldmap");
    sel.replaceChildren(...data.logsources.map((l, i) => el("option", { value: i }, l.title)));
    const render = () => {
      const ls = data.logsources[Number(sel.value) || 0];
      const targets = data.targets.filter((t) => ls.targets.includes(t.key));
      const others = data.targets.filter((t) => !ls.targets.includes(t.key));
      const head = el("tr", {}, el("th", { scope: "col" }, "Sigma field"),
        targets.map((t) => el("th", { scope: "col", title: t.siem }, `${vendorOf(t)} ${shortLabel(t)}`)));
      const rows = ls.rows.map((r) => el("tr", {}, el("th", { scope: "row" }, r.field),
        targets.map((t) => {
          const names = r.cells[t.key];
          return names
            ? el("td", {}, names.map((n, i) => [i ? ", " : "", el("code", {}, n)]))
            : el("td", { class: "none", "aria-label": "not supported" }, "–");
        })));
      table.replaceChildren(el("thead", {}, head), el("tbody", {}, rows));
      $("#fm-note").textContent = others.length
        ? `Not shown, because they cover other logsources: ${others.map((t) => `${t.siem} ${t.language}`).join(", ")}.` : "";
    };
    sel.addEventListener("change", render);
    render();
  } catch (err) {
    table.replaceChildren(el("caption", {}, `Couldn't build the field map: ${err.message}`));
  }
}

// ------------------------------------------------------------------ agent tests

const RUN_CMD = '.\\.venv\\Scripts\\python.exe agent-tests\\run.py --claude "$env:USERPROFILE\\.local\\bin\\claude.exe"';

function runLabel(file) {
  const m = file.match(/^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})/);
  return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}` : file;
}

async function loadAgents() {
  const list = $("#run-list"), detail = $("#run-detail");
  let runs = [];
  try { runs = await api("/api/agent-runs"); } catch (err) { detail.replaceChildren(el("p", {}, err.message)); return; }
  if (!runs.length) {
    list.replaceChildren();
    detail.replaceChildren(el("div", { class: "empty" },
      el("h3", {}, "No runs yet"),
      el("p", {}, "Sign the Claude CLI in once, then run the kit from PowerShell in this repo. Results appear here when it finishes."),
      el("pre", { class: "code-block" }, RUN_CMD),
      el("div", { class: "row-actions" }, el("button", { class: "btn small", onclick: () => copy(RUN_CMD, "command") }, "Copy command"))));
    return;
  }
  const buttons = runs.map((r) => el("button", { "aria-pressed": "false", onclick: (e) => pick(r, e.currentTarget) },
    el("span", {}, runLabel(r.file)),
    el("span", { class: r.passed === r.total ? "tests-ok" : "tests-bad" }, `${r.passed}/${r.total}`)));
  list.replaceChildren(...buttons.map((b) => el("li", {}, b)));
  async function pick(r, btn) {
    buttons.forEach((b) => b.setAttribute("aria-pressed", b === btn));
    const cases = await api(`/api/agent-run?file=${encodeURIComponent(r.file)}`);
    detail.replaceChildren(...cases.map(caseCard));
  }
  pick(runs[0], buttons[0]);
}

function caseCard(c) {
  return el("article", { class: "case" },
    el("div", { class: "case-head" }, cell(c.passed ? "ok" : "gap", c.passed ? "passed" : "failed"),
      el("h3", {}, c.id), el("span", { class: "meta" }, `${c.seconds}s`)),
    el("ul", { class: "checks" }, c.checks.map((k) => el("li", {},
      cell(k.ok ? "ok" : "gap", k.ok ? "pass" : "fail"),
      el("span", {}, k.check, !k.ok && k.detail ? el("span", { class: "detail" }, ` (${k.detail})`) : "")))),
    c.final_answer ? el("details", { class: "q" }, el("summary", {}, el("span", { class: "name" }, "Final answer")),
      el("div", { class: "q-body" }, el("pre", { class: "code-block" }, c.final_answer))) : null);
}

// ------------------------------------------------------------------ gates

$("#run-gates").addEventListener("click", async (e) => {
  const btn = e.currentTarget, list = $("#gate-steps");
  btn.disabled = true;
  btn.textContent = "Running gates…";
  list.replaceChildren(el("li", {}, "Running lint, spec check, policy and unit tests. This usually takes under a minute."));
  try {
    const res = await api("/api/gates", {});
    if (res.busy) { list.replaceChildren(el("li", {}, "Gates are already running in another tab. Try again when they finish.")); return; }
    list.replaceChildren(...res.steps.map((s) => el("li", {},
      el("div", { class: "head" }, cell(s.exit === 0 ? "ok" : "gap", s.exit === 0 ? "passed" : "failed"),
        s.name, el("span", { class: "meta" }, s.exit === 0 ? "passed" : `failed (exit ${s.exit})`)),
      s.output ? el("pre", { class: "code-block" }, s.output) : null)));
    toast(res.passed ? "All gates passed" : "A gate failed");
  } catch (err) {
    list.replaceChildren(el("li", {}, `Couldn't run the gates: ${err.message}`));
  } finally {
    btn.disabled = false;
    btn.textContent = "Run gates";
  }
});

// ------------------------------------------------------------------ boot

initTabs();
show(location.hash.slice(1) || "coverage");
