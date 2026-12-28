// Vacine Watch: bridge. Runs in the extension's isolated world in every frame.
// Carries signals from the detector to the background worker and shows the in-page warning.
(() => {
  "use strict";

  // The detector announces signals with a DOM event. Give it a name the page cannot guess, so page
  // scripts can neither listen for our signals nor forge them. The detector (declared after this
  // script in the manifest) reads the attribute and removes it before any page script runs.
  const name = "vw-" + Array.from(crypto.getRandomValues(new Uint32Array(3)), (n) => n.toString(36)).join("");
  const root = document.documentElement;
  if (root) root.setAttribute("data-vacine-watch", name);

  // Every signal the detector can raise, with the kinds of data it may name.
  const KINDS = {
    exfil: ["password", "card"], cleartext: ["password", "card"], "insecure-page": ["password", "card"],
    clipboard: ["hidden", "obfuscated"], "token-url": ["token"], oauth: ["no-state", "implicit"],
    "weak-token": ["alg-none", "no-expiry"], lookalike: ["mixed", "confusable"], "ai-hidden": ["instructions"],
    "ai-exfil": ["image"], "page-secret": ["key"],
  };
  // A notice is something to know about the page, shown in the popup only. Everything else is a
  // warning: something is happening to your data now, so a box and a notification appear as well.
  const NOTICE = new Set(["token-url", "oauth", "ai-hidden", "page-secret", "weak-token/no-expiry"]);

  // Signals originate in the page's world, so treat every field as untrusted input.
  function clean(raw) {
    let s;
    try { s = JSON.parse(raw); } catch (_) { return null; }
    if (!s || !Object.hasOwn(KINDS, s.type) || !KINDS[s.type].includes(s.data)) return null;
    return {
      type: s.type, level: NOTICE.has(s.type) || NOTICE.has(s.type + "/" + s.data) ? "yellow" : "red", data: s.data,
      via: String(s.via || "").replace(/[^\w ]/g, "").slice(0, 24),
      dest: String(s.dest || "").toLowerCase().replace(/[^a-z0-9.:\-\[\] ]/g, "").slice(0, 80),
      page: location.host || "this page",
    };
  }

  // The on/off switch (popup). While off, nothing is forwarded and no warning is drawn.
  let on = true;
  let whenOff = () => {};
  try {
    chrome.storage.local.get("enabled").then((v) => { on = v.enabled !== false; }).catch(() => {});
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local" || !changes.enabled) return;
      on = changes.enabled.newValue !== false;
      if (!on) whenOff();
    });
  } catch (_) { /* extension reloaded */ }

  function forward(e) {
    if (!on) return;
    const signal = clean(e.detail);
    if (!signal) return;
    try { chrome.runtime.sendMessage({ kind: "signal", signal }).catch(() => {}); } catch (_) { /* extension reloaded */ }
  }
  document.addEventListener(name, forward);
  setTimeout(() => {
    // If the detector somehow ran first it is using the fallback name; listen there instead.
    if (root && root.getAttribute("data-vacine-watch") === name) {
      root.removeAttribute("data-vacine-watch");
      document.addEventListener("vacine-watch", forward);
    }
  }, 0);

  // ------------------------------------------------------- in-page warning
  if (window.top !== window) return;

  const CSS = `
    .stack { display: flex; flex-direction: column; gap: 10px; width: 340px; max-width: calc(100vw - 32px);
             font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    .card { background: #1b1b19; color: #f2f2ee; border-radius: 12px; padding: 14px 16px;
            box-shadow: 0 10px 34px rgba(0,0,0,.35); border-left: 4px solid #f0675c; }
    p { margin: 0; }
    .title { font-weight: 650; margin-bottom: 4px; }
    .body { color: #c9c9c2; }
    .advice { margin-top: 8px; }
    .row { display: flex; gap: 8px; margin-top: 12px; justify-content: flex-end; }
    button { font: inherit; font-size: 12.5px; padding: 5px 11px; border-radius: 7px; cursor: pointer;
             border: 1px solid #4a4a45; background: transparent; color: #f2f2ee; }
    button.primary { background: #f2f2ee; color: #1b1b19; border-color: #f2f2ee; }`;

  let host = null;
  let stack = null;      // kept here because a closed shadow root is not reachable from the page (or from us) later

  whenOff = () => { if (stack) stack.replaceChildren(); };   // switched off: take down any warning still showing

  function toast(m) {
    if (!on) return;
    if (!host) {
      host = document.createElement("div");
      host.style.cssText = "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;";
      const shadow = host.attachShadow({ mode: "closed" });
      const style = document.createElement("style");
      style.textContent = CSS;
      stack = document.createElement("div");
      stack.className = "stack";
      shadow.append(style, stack);
    }
    if (!host.isConnected) (document.body || document.documentElement).appendChild(host);

    const card = document.createElement("div");
    card.className = "card";
    card.setAttribute("role", "alert");
    for (const part of ["title", "body", "advice"]) {
      const p = document.createElement("p");
      p.className = part;
      p.textContent = m.text[part];
      card.appendChild(p);
    }
    const row = document.createElement("div");
    row.className = "row";
    if (m.signal.type === "exfil" && m.signal.dest.includes(".")) {
      const trust = document.createElement("button");
      trust.textContent = "This is expected";
      trust.title = `Stop warning when ${m.signal.page} sends this to ${m.signal.dest}`;
      trust.onclick = () => {
        chrome.runtime.sendMessage({ kind: "trust", page: m.signal.page, dest: m.signal.dest }).catch(() => {});
        card.remove();
      };
      row.appendChild(trust);
    }
    const close = document.createElement("button");
    close.className = "primary";
    close.textContent = "Dismiss";
    close.onclick = () => card.remove();
    row.appendChild(close);
    card.appendChild(row);
    stack.appendChild(card);
  }

  chrome.runtime.onMessage.addListener((m) => {
    if (m && m.kind === "toast" && m.signal && m.text) toast(m);
  });
})();
