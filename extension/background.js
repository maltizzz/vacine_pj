// Vacine Watch: background worker. Decides whether a signal becomes a warning, and remembers it for the popup.
// Makes no network requests. Signals contain no typed values, only: kind of data, channel, page host, destination host.
"use strict";
importScripts("messages.js");

const RED = "#d63a2f";
const key = (tabId) => "tab" + tabId;
const pair = (page, dest) => page + ">" + dest;

// Storage updates are read-modify-write; run them one at a time.
let queue = Promise.resolve();
const serial = (fn) => (queue = queue.then(fn, fn));

async function tabSignals(tabId) {
  return (await chrome.storage.session.get(key(tabId)))[key(tabId)] || [];
}

async function paint(tabId, signals) {
  try {
    await chrome.action.setBadgeBackgroundColor({ tabId, color: RED });
    await chrome.action.setBadgeText({ tabId, text: signals.length ? String(signals.length) : "" });
  } catch (_) { /* tab closed */ }
}

async function onSignal(signal, tab) {
  const trust = (await chrome.storage.local.get("trust")).trust || {};
  if (signal.type === "exfil" && trust[pair(signal.page, signal.dest)]) return;

  const signals = await tabSignals(tab.id);
  const same = (x) => x.type === signal.type && x.data === signal.data && x.dest === signal.dest && x.page === signal.page;
  if (signals.some(same)) return;                       // already warned about this on this tab
  signals.push({ ...signal, time: Date.now() });
  await chrome.storage.session.set({ [key(tab.id)]: signals.slice(-30) });
  await paint(tab.id, signals);

  const text = describeSignal(signal);
  chrome.tabs.sendMessage(tab.id, { kind: "toast", signal, text }, { frameId: 0 }).catch(() => {});
  chrome.notifications.create({
    type: "basic", iconUrl: "icons/128.png", priority: 2,
    title: text.title, message: `${text.body} ${text.advice}`,
  });
}

chrome.runtime.onMessage.addListener((m, sender, reply) => {
  if (!m || sender.id !== chrome.runtime.id) return;

  if (m.kind === "signal" && sender.tab && m.signal) {
    serial(() => onSignal(m.signal, sender.tab));
    return;
  }
  if (m.kind === "get") {
    tabSignals(m.tabId).then((signals) => reply({ signals: signals.map((s) => ({ ...s, text: describeSignal(s) })) }));
    return true;
  }
  if (m.kind === "clear") {
    serial(async () => {
      await chrome.storage.session.remove(key(m.tabId));
      await paint(m.tabId, []);
      reply({ ok: true });
    });
    return true;
  }
  if (m.kind === "trust") {
    const tabId = m.tabId ?? (sender.tab && sender.tab.id);
    serial(async () => {
      const trust = (await chrome.storage.local.get("trust")).trust || {};
      trust[pair(m.page, m.dest)] = Date.now();
      await chrome.storage.local.set({ trust });
      if (tabId != null) {
        const left = (await tabSignals(tabId)).filter((s) => !(s.type === "exfil" && s.page === m.page && s.dest === m.dest));
        await chrome.storage.session.set({ [key(tabId)]: left });
        await paint(tabId, left);
      }
      reply({ ok: true });
    });
    return true;
  }
});

// First install: open the short guide once, so nobody has to guess what a silent extension does.
chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === "install") chrome.tabs.create({ url: chrome.runtime.getURL("guide.html") });
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove(key(tabId)));
