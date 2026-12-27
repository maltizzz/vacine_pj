// Vacine Watch: popup. Shows what was detected on the current tab; green and empty when nothing was.
"use strict";

const $ = (id) => document.getElementById(id);

async function currentTabId() {
  const forced = new URLSearchParams(location.search).get("tab");     // lets the popup be opened as a page for testing
  if (forced) return Number(forced);
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab ? tab.id : null;
}

function p(cls, text) {
  const n = document.createElement("p");
  n.className = cls;
  n.textContent = text;
  return n;
}

async function render() {
  const tabId = await currentTabId();
  const { signals = [], on = true } = await chrome.runtime.sendMessage({ kind: "get", tabId });
  const list = $("signals");
  list.replaceChildren();
  $("power").setAttribute("aria-checked", String(on));
  $("clear").hidden = !on || !signals.length;
  $("howto").hidden = !on || Boolean(signals.length);

  if (!on) {
    $("light").className = "dot off";
    $("headline").textContent = "Vacine Watch is off";
    $("sub").textContent = "No page is being watched and no warnings will appear. Use the switch to turn it back on.";
    return;
  }

  if (!signals.length) {
    $("light").className = "dot green";
    $("headline").textContent = "Nothing risky detected on this tab";
    $("sub").textContent = "Vacine Watch is on and watching this page.";
    return;
  }
  const warnings = signals.filter((x) => x.level !== "yellow").length;
  const notices = signals.length - warnings;
  const count = (n, word) => (n === 1 ? `1 ${word}` : `${n} ${word}s`);
  $("light").className = warnings ? "dot red" : "dot yellow";
  $("headline").textContent = [warnings && count(warnings, "warning"), notices && count(notices, "notice")].filter(Boolean).join(", ") + " on this tab";
  $("sub").textContent = "";

  for (const s of signals.slice().reverse()) {
    const li = document.createElement("li");
    li.className = s.level === "yellow" ? "notice" : "warning";
    li.append(p("title", s.text.title), p("body", s.text.body), p("advice", s.text.advice));
    const meta = document.createElement("div");
    meta.className = "meta";
    const when = document.createElement("span");
    when.textContent = new Date(s.time).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    meta.append(when);
    if (s.type === "exfil" && s.dest.includes(".")) {
      const trust = document.createElement("button");
      trust.textContent = `Expected: trust ${s.dest} here`;
      trust.onclick = async () => {
        await chrome.runtime.sendMessage({ kind: "trust", tabId, page: s.page, dest: s.dest });
        render();
      };
      meta.append(trust);
    }
    li.append(meta);
    list.append(li);
  }
}

// The switch: off pauses every check on every tab until it is turned on again.
$("power").onclick = async () => {
  const on = $("power").getAttribute("aria-checked") === "true";
  await chrome.runtime.sendMessage({ kind: "power", on: !on });
  render();
};

$("clear").onclick = async () => {
  const tabId = await currentTabId();
  await chrome.runtime.sendMessage({ kind: "clear", tabId });
  render();
};

render();
