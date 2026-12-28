// vacine web page. One page, two ways to run:
//
//   desktop mode  served by `python3 functions/vacine` (the URL carries an access token). The scan runs in the
//                 Python scanner and covers the machine as well as the folder.
//   browser mode  opened on its own (a file, or any static host). The user picks a folder with the
//                 browser's folder chooser and main/web/scan.js checks it inside the page.
//
// Everything shown comes from scanned files and is inserted with textContent only: file names,
// history lines and extension names are untrusted text.
"use strict";

const token = new URLSearchParams(location.hash.slice(1)).get("t") || sessionStorage.getItem("vacine-token") || "";
const DESKTOP = Boolean(token);
if (DESKTOP) {
  sessionStorage.setItem("vacine-token", token);
  history.replaceState(null, "", location.pathname);
}

const $ = (id) => document.getElementById(id);
const WORD = { red: "Red", yellow: "Yellow", green: "Green", skip: "Not checked", pending: "Checking…" };
const expanded = new Set();      // categories the user opened; survives re-renders
const applied = new Map();       // finding id -> {ok, message}
const localFixes = new Map();    // browser mode: finding id -> function that applies the fix
let firstRender = true;
let lastStamp = "";
let picked = null;               // browser mode: the chosen directory handle or FileList
let lastScan = null;             // the report on screen, for the AI prompt

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

async function api(path, body) {
  const res = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { "X-Vacine-Token": token, ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, data: await res.json().catch(() => ({})) };
}

function toast(text) {
  const t = $("toast");
  t.textContent = text;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 2600);
}

function confirmAction(title, text) {
  return new Promise((resolve) => {
    const d = $("confirm");
    $("confirm-title").textContent = title;
    $("confirm-text").textContent = text;
    const done = (v) => { d.close(); $("confirm-yes").onclick = $("confirm-no").onclick = d.oncancel = null; resolve(v); };
    $("confirm-yes").onclick = () => done(true);
    $("confirm-no").onclick = () => done(false);
    d.oncancel = () => done(false);
    d.showModal();
  });
}

function list(cls, items) {
  const ul = el("ul", cls);
  for (const i of items) ul.append(el("li", "", i));
  return ul;
}

// ---------------------------------------------------------------- rendering

function renderFinding(f, rerender) {
  const row = el("div", "finding " + f.level);
  row.append(el("span", "dot small " + f.level));
  const main = el("div", "main");
  main.append(el("div", "title", f.title));
  if (f.reason) main.append(el("p", "reason", f.reason));
  if (f.evidence.length) {
    const ev = list("evidence", f.evidence);
    if (f.more) ev.append(el("li", "more", `… and ${f.more} more`));
    main.append(ev);
  }
  if (f.solution) main.append(el("p", "solution", f.solution));

  if (f.fix || f.command) {
    const actions = el("div", "actions");
    const state = applied.get(f.id);
    if (f.fix && !(state && state.ok)) {
      const b = el("button", "", f.fix.label);
      b.onclick = async () => {
        if (!(await confirmAction(f.fix.label + "?", f.fix.describe))) return;
        b.disabled = true;
        let result;
        if (localFixes.has(f.id)) {
          try { result = { ok: true, message: await localFixes.get(f.id)() }; }
          catch (e) { result = { ok: false, message: e.message || "Could not apply." }; }
        } else {
          const { data } = await api("/api/fix", { id: f.id });
          result = { ok: !!data.ok, message: data.message || data.error || "Failed." };
        }
        applied.set(f.id, result);
        rerender();
      };
      actions.append(b);
    }
    if (state) actions.append(el("span", state.ok ? "applied" : "failed", (state.ok ? "✓ " : "") + state.message));
    if (f.command) {
      actions.append(el("code", "cmd", f.command));
      const c = el("button", "quiet", "Copy");
      c.onclick = () => navigator.clipboard.writeText(f.command).then(() => toast("Copied"));
      actions.append(c);
    }
    main.append(actions);
  }
  row.append(main);
  return row;
}

function renderCategory(c, rerender) {
  const li = el("li");
  const d = el("details");
  d.open = expanded.has(c.id);
  d.ontoggle = () => (d.open ? expanded.add(c.id) : expanded.delete(c.id));

  const s = el("summary");
  s.append(el("span", "dot " + c.level));
  s.append(el("span", "cat-name", c.name));
  const flagged = c.findings.filter((f) => f.level === "red" || f.level === "yellow").length;
  s.append(el("span", "cat-note", c.level === "pending" ? "" : flagged ? `${flagged} to review` : WORD[c.level]));
  s.append(el("span", "chev", "▶"));
  d.append(s);

  const b = el("div", "body");
  b.append(el("p", "lede", c.summary));
  b.append(el("h3", "", "Types of risk"), list("chips", c.risk_types));
  b.append(el("h3", "", "What vacine found here"));
  if (c.level === "pending") b.append(el("p", "lede", "Checking…"));
  for (const f of c.findings) b.append(renderFinding(f, rerender));
  if (flagged && c.level !== "pending") {
    const ask = el("p", "ask");
    const one = el("button", "quiet", "Make a prompt for an AI assistant: this case only");
    one.onclick = () => openPrompt(c.id);
    ask.append(one);
    b.append(ask);
  }
  if (c.extension_checks.length) {
    b.append(el("h3", "", "Also watched live by the browser extension"), list("plain", c.extension_checks));
  }
  b.append(el("h3", "", "Root causes"), list("plain", c.root_causes));
  b.append(el("h3", "", "General solutions"), list("plain", c.solutions));
  const doc = el("p", "doc");
  const a = el("a", "", "Reference notes and sources");
  a.href = (DESKTOP ? "/cases/" : "../../data/cases/") + c.doc;
  a.target = "_blank";
  a.rel = "noopener";
  doc.append(a);
  b.append(doc);
  d.append(b);
  li.append(d);
  return li;
}

function render(scan) {
  const rerender = () => render(scan);
  $("welcome").hidden = true;
  $("summary").hidden = false;
  $("lights").replaceChildren(...scan.categories.map((c) => {
    const dot = el("span", "dot " + c.level);
    dot.title = `${c.name}: ${WORD[c.level]}`;
    return dot;
  }));
  const n = scan.counts;
  $("status").textContent = scan.done
    ? `${n.red} red · ${n.yellow} yellow · ${n.green} green` + (n.skip ? ` · ${n.skip} not checked` : "") +
      `   —   ${scan.target || "this machine only"}, ${scan.started}, ${scan.seconds} s`
    : `${scan.stage || "Checking"}…`;
  if (scan.done && firstRender) {
    for (const c of scan.categories) if (c.level === "red") expanded.add(c.id);
    firstRender = false;
  }
  $("categories").replaceChildren(...scan.categories.map((c) => renderCategory(c, rerender)));
  $("scan-btn").hidden = $("choose").hidden = false;
  $("scan-btn").disabled = $("choose").disabled = !scan.done;
  $("scan-btn").textContent = scan.done ? "Scan again" : "Scanning…";
  lastScan = scan;
  $("ai-row").hidden = !(scan.done && n.red + n.yellow > 0);
}

// ------------------------------------------------- prompt for an AI assistant
// The wording and the safety of the prompt live in prompt.js; this is only the dialog around it.

let promptScope = "all";

function refreshPrompt() {
  if (!lastScan) return;
  const made = VacinePrompt.build(lastScan, { scope: promptScope, levels: $("ai-levels").value, mode: $("ai-mode").value });
  const one = promptScope === "all" ? null : lastScan.categories.find((c) => c.id === promptScope);
  $("ai-scope").textContent = one ? `For the case “${one.name}”.` : "For every case of this scan.";
  $("ai-text").value = made.text;
  $("ai-count").textContent = `${made.count} finding${made.count === 1 ? "" : "s"} (${made.red} red, ${made.yellow} yellow), ` +
    `${made.text.length.toLocaleString()} characters` + (made.left ? `. ${made.left} more did not fit: fix these first, then scan again.` : ".");
  $("ai-copy").disabled = $("ai-save").disabled = !made.count;
}

function openPrompt(scope) {
  promptScope = scope || "all";
  refreshPrompt();
  $("ai-text").scrollTop = 0;
  if (!$("ai").open) $("ai").showModal();
}

async function copyPrompt() {
  const box = $("ai-text");
  try {
    await navigator.clipboard.writeText(box.value);
  } catch (_) {                      // the clipboard is closed to this page: fall back to the selection
    box.focus();
    box.select();
    if (!document.execCommand("copy")) return toast("Could not copy. Select the text and copy it yourself.");
  }
  toast("Copied. Paste it into your assistant.");
}

function savePrompt() {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([$("ai-text").value], { type: "text/markdown" }));
  a.download = "vacine-prompt.md";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

function reset() {
  applied.clear();
  expanded.clear();
  localFixes.clear();
  firstRender = true;
  lastStamp = "";
}

// ------------------------------------------------------------- desktop mode

async function refresh(force) {
  const { status, data } = await api("/api/state");
  if (status === 403) {
    $("summary").hidden = false;
    $("status").textContent = "This page was opened without its access token. Start vacine again from the terminal.";
    return;
  }
  if (!$("path").dataset.touched && !$("path").value) $("path").value = data.default_path || "";
  if (data.scan) {
    const stamp = JSON.stringify([data.scan.done, data.scan.stage, data.scan.started, data.scan.seconds]);
    if (force || stamp !== lastStamp) render(data.scan);
    lastStamp = stamp;
    if (!data.scan.done) setTimeout(refresh, 500);
  } else {
    $("summary").hidden = false;
    $("status").textContent = "Choose a folder and press Scan.";
    $("scan-btn").hidden = false;
  }
}

async function startDesktopScan(path) {
  const { status, data } = await api("/api/scan", { path });
  if (status !== 200) return toast(data.error || "Could not start the scan.");
  reset();
  refresh(true);
}

// A small folder browser over the scanner's API, so nobody has to type a path.
async function browse(path) {
  const { status, data } = await api("/api/ls?path=" + encodeURIComponent(path || ""));
  if (status !== 200) return toast(data.error || "Cannot open that folder.");
  const d = $("browser");
  $("browser-path").textContent = data.display;
  const rows = [];
  if (data.parent) {
    const up = el("li", "up", "↑  Parent folder");
    up.onclick = () => browse(data.parent);
    rows.push(up);
  }
  for (const name of data.dirs) {
    const li = el("li", "", name);
    li.tabIndex = 0;
    li.onclick = () => browse(data.path + "/" + name);
    li.onkeydown = (e) => { if (e.key === "Enter") li.onclick(); };
    rows.push(li);
  }
  if (!data.dirs.length) rows.push(el("li", "empty", "No sub-folders here."));
  $("browser-list").replaceChildren(...rows);
  $("browser-use").onclick = () => {
    d.close();
    $("path").value = data.display;
    $("path").dataset.touched = "1";
    startDesktopScan(data.path);
  };
  $("browser-cancel").onclick = () => d.close();
  if (!d.open) d.showModal();
}

// ------------------------------------------------------------- browser mode

async function scanPicked() {
  if (!picked) return;
  reset();
  $("picked").hidden = false;
  const onUpdate = (report) => {
    $("picked").textContent = report.target;
    if (report.done) {
      for (const c of report.categories) for (const f of c.findings) {
        if (f.fix && f.fix.run) localFixes.set(f.id, f.fix.run);
      }
    }
    const stamp = JSON.stringify([report.done, report.stage]);
    if (stamp !== lastStamp) render(report);
    lastStamp = stamp;
  };
  try {
    if (picked.kind === "directory") await VacineScan.scanDirectory(picked, VACINE_CATALOG, onUpdate);
    else await VacineScan.scanFileList(picked, VACINE_CATALOG, onUpdate);
  } catch (e) {
    $("summary").hidden = false;
    $("status").textContent = `The folder could not be read (${e.name || "error"}: ${e.message || e}).`;
    $("scan-btn").hidden = $("choose").hidden = false;
    $("scan-btn").disabled = $("choose").disabled = false;
    $("scan-btn").textContent = "Try again";
  }
}

function problem(text) {
  if (text) $("welcome").hidden = false;
  $("problem").hidden = !text;
  $("problem").textContent = text || "";
}

async function chooseInBrowser() {
  problem("");
  if (!window.showDirectoryPicker) return $("fallback").click();      // Firefox and Safari: the classic folder input
  try {
    picked = await window.showDirectoryPicker({ mode: "read" });
  } catch (e) {
    // AbortError: cancelled, or Chrome refused a protected folder and said so itself. Anything else
    // means the chooser cannot run here at all (an embedded preview pane, a locked-down browser).
    if (e.name !== "AbortError") {
      problem(`The browser's folder chooser is not available here (${e.name}: ${String(e.message).replace(/\.$/, "")}). ` +
              "Use the basic folder picker below, drop a folder onto this page, or open the page in a normal Chrome window.");
    }
    return;
  }
  scanPicked();
}

// Dropping a folder on the page works where the chooser dialog does not.
function enableDrop() {
  addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("dropping"); });
  addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("dropping"); });
  addEventListener("drop", async (e) => {
    e.preventDefault();
    document.body.classList.remove("dropping");
    const item = [...e.dataTransfer.items].find((i) => i.kind === "file");
    if (!item) return;
    if (!item.getAsFileSystemHandle) return problem("This browser cannot read a dropped folder. Use the basic folder picker below.");
    let handle;
    try { handle = await item.getAsFileSystemHandle(); } catch (err) { return problem(`The dropped folder could not be opened (${err.name}).`); }
    if (!handle || handle.kind !== "directory") return problem("That was a file. Drop a folder.");
    problem("");
    picked = handle;
    scanPicked();
  });
}

// ------------------------------------------------------------------- start

$("ai-btn").onclick = () => openPrompt("all");
$("ai-levels").onchange = $("ai-mode").onchange = refreshPrompt;
$("ai-copy").onclick = copyPrompt;
$("ai-save").onclick = savePrompt;
$("ai-close").onclick = () => $("ai").close();
$("help-btn").onclick = () => $("help").showModal();
$("help-close").onclick = () => $("help").close();
$("help-skip").textContent = DESKTOP
  ? "There was nothing to look at, or this check does not exist for your system."
  : "A web page cannot see system settings such as updates, firewall or disk encryption.";
$("help-mode").textContent = DESKTOP
  ? "This page was started by the vacine scanner, so it checks this computer's settings as well as the folder."
  : "Chrome does not allow picking Desktop, Documents or Downloads themselves. Pick a folder inside them. " +
    "To also check this computer's settings, run the full scanner: python3 functions/vacine";

$("scan-form").onsubmit = (e) => {
  e.preventDefault();
  if (DESKTOP) startDesktopScan($("path").value);
  else scanPicked();
};

if (DESKTOP) {
  $("path").hidden = false;
  $("path").oninput = () => ($("path").dataset.touched = "1");
  $("choose").onclick = () => browse($("path").value);
  $("foot").textContent = "Everything runs on this computer. vacine reads settings and files, sends nothing anywhere, " +
    "and changes something only when you press a fix button and confirm it.";
  refresh(true);
} else {
  $("welcome").hidden = false;
  $("choose").hidden = true;                 // the welcome screen has the one button that matters
  $("choose").onclick = $("choose-big").onclick = chooseInBrowser;
  $("choose-classic").onclick = () => { problem(""); $("fallback").click(); };
  enableDrop();
  $("fallback").onchange = () => {
    if ($("fallback").files.length) { picked = $("fallback").files; scanPicked(); }
  };
  $("foot").textContent = "This page checks the folder only. Seven of the nineteen cases depend on system settings a " +
    "web page cannot see (updates, disk encryption, firewall, browser extensions…); for those, run the desktop " +
    "scanner: python3 functions/vacine";
}
