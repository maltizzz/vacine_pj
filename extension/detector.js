// Vacine Watch: detector. Runs in the page's own JavaScript world, before any page script.
//
// It remembers what you type into password and card fields (in memory, in this tab only) and
// watches every way a script can send data out. If one of those values is about to leave for a
// different site, or leave unencrypted, it raises a signal. It also watches the clipboard for
// commands the page tries to plant there (the "ClickFix" scam).
//
// It never sends, stores or logs the values themselves: a signal carries only the kind of data
// ("password"), the channel ("fetch") and the destination host.
(() => {
  "use strict";

  const root = document.documentElement;
  const channel = (root && root.getAttribute("data-vacine-watch")) || "vacine-watch";
  if (root) root.removeAttribute("data-vacine-watch");
  const MARK = Symbol.for("vacine.watch");
  if (window[MARK]) return;
  try { Object.defineProperty(window, MARK, { value: true }); } catch (_) { /* frozen window */ }

  // Native references taken before the page can replace them.
  const dispatch = EventTarget.prototype.dispatchEvent;
  const listen = EventTarget.prototype.addEventListener;
  const CE = CustomEvent;
  const toJSON = JSON.stringify;

  // ---------------------------------------------------------------- sites

  const MULTI = new Set(("co.uk org.uk ac.uk gov.uk co.kr or.kr ac.kr go.kr ne.kr re.kr co.jp or.jp ne.jp ac.jp go.jp " +
    "com.au net.au org.au edu.au co.nz com.br com.cn net.cn org.cn com.tw com.hk com.sg co.in co.id com.mx com.tr co.za " +
    "com.ar github.io gitlab.io pages.dev vercel.app netlify.app herokuapp.com web.app firebaseapp.com azurewebsites.net " +
    "cloudfront.net amazonaws.com appspot.com blogspot.com workers.dev").split(" "));
  const LOCAL = /^(localhost|127\.0\.0\.1|\[::1\])$/;

  function siteOf(host) {
    host = String(host || "").toLowerCase().replace(/\.$/, "");
    if (!host.includes(".") || /^[\d.]+$/.test(host) || host.startsWith("[")) return host;
    const p = host.split(".");
    const two = p.slice(-2).join(".");
    return MULTI.has(two) && p.length >= 3 ? p.slice(-3).join(".") : two;
  }

  const SELF = siteOf(location.hostname);
  const insecurePage = location.protocol === "http:" && !LOCAL.test(location.hostname);

  // Destinations that legitimately receive credentials typed on someone else's page.
  const PAYMENT = ("stripe.com stripe.network paypal.com braintreegateway.com braintree-api.com adyen.com adyenpayments.com " +
    "checkout.com squareup.com squarecdn.com klarna.com shopifycs.com shopify.com authorize.net worldpay.com cybersource.com " +
    "mollie.com razorpay.com tosspayments.com inicis.com kcp.co.kr nicepay.co.kr payco.com kakaopay.com apple.com google.com " +
    "amazon.com amazonpay.com").split(" ");
  const IDENTITY = ("auth0.com okta.com oktapreview.com microsoftonline.com live.com microsoft.com google.com googleapis.com " +
    "apple.com amazoncognito.com onelogin.com duosecurity.com pingidentity.com firebaseapp.com kakao.com naver.com github.com " +
    "gitlab.com salesforce.com force.com atlassian.com 1password.com bitwarden.com lastpass.com dashlane.com").split(" ");

  function expected(kind, host) {
    const list = kind === "card" ? PAYMENT : IDENTITY;
    if (kind === "password" && /^cognito-idp\.[a-z0-9-]+\.amazonaws\.com$/.test(host)) return true;
    return list.some((d) => host === d || host.endsWith("." + d));
  }

  // ---------------------------------------------------- what the user typed

  const needles = new Map();          // value -> { kind, variants }
  const known = new WeakMap();        // input element -> kind
  const CARD_HINT = /card.?(?:number|num|no)\b|cardnumber|cc.?(?:number|num|no)\b|ccnum|\bpan\b/i;

  function luhn(d) {
    let sum = 0;
    for (let i = d.length - 1, alt = false; i >= 0; i--, alt = !alt) {
      let n = d.charCodeAt(i) - 48;
      if (alt && (n *= 2) > 9) n -= 9;
      sum += n;
    }
    return sum % 10 === 0;
  }

  function kindOf(el) {
    if (!(el instanceof HTMLInputElement)) return null;
    if (known.has(el)) return known.get(el);
    let kind = null;
    if (el.type === "password") kind = "password";
    else if (String(el.autocomplete || "").includes("cc-number") ||
             CARD_HINT.test(el.name + " " + el.id + " " + (el.placeholder || ""))) kind = "card";
    if (kind) {
      known.set(el, kind);
      if (insecurePage) emit({ type: "insecure-page", level: "red", data: kind, via: "page", dest: location.host });
    }
    return kind;
  }

  function remember(value, kind) {
    if (needles.has(value)) return;
    const enc = encodeURIComponent(value);
    const variants = new Set([value, enc, enc.replace(/%20/g, "+"), toJSON(value).slice(1, -1),
                              value.split("").reverse().join("")]);
    needles.set(value, { kind, variants: [...variants] });
    if (needles.size > 40) needles.delete(needles.keys().next().value);
  }

  function note(el) {
    if (!(el instanceof HTMLInputElement)) return;
    let kind = kindOf(el);
    const value = el.value || "";
    const digits = value.replace(/[\s-]/g, "");
    if (!kind && /^\d{13,19}$/.test(digits) && luhn(digits) && /^(text|tel|number|)$/.test(el.type)) kind = "card";
    if (kind === "card") {
      const d = value.replace(/\D/g, "");
      if (d.length >= 13 && d.length <= 19 && luhn(d)) remember(d, "card");
    } else if (kind === "password" && value.length >= 6 && new Set(value).size >= 4) {
      remember(value, "password");
    }
  }

  const onField = (e) => { try { note(e.composedPath ? e.composedPath()[0] : e.target); } catch (_) {} };
  listen.call(document, "input", onField, true);
  listen.call(document, "change", onField, true);
  listen.call(document, "focusin", (e) => { try { kindOf(e.composedPath()[0]); } catch (_) {} }, true);
  listen.call(document, "DOMContentLoaded", () => {
    try { document.querySelectorAll("input[type=password]").forEach(kindOf); } catch (_) {}
  });

  // ------------------------------------------------------------- matching

  function expand(text) {
    const out = [text];
    if (text.length > 300000) return out;
    if (text.includes("%")) { try { out.push(decodeURIComponent(text)); } catch (_) {} }
    const b64 = text.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g);
    if (b64) for (const tok of b64.slice(0, 30)) {
      try { out.push(atob(tok.replace(/-/g, "+").replace(/_/g, "/"))); } catch (_) {}
    }
    const hex = text.match(/(?:[0-9a-fA-F]{2}){8,}/g);
    if (hex) for (const h of hex.slice(0, 10)) {
      let s = "";
      for (let i = 0; i < h.length && i < 4000; i += 2) s += String.fromCharCode(parseInt(h.substr(i, 2), 16));
      out.push(s);
    }
    return out;
  }

  function kindsIn(texts) {
    const found = new Set();
    for (const raw of texts) {
      if (typeof raw !== "string" || !raw) continue;
      for (const text of expand(raw)) {
        let squeezed = null;
        for (const [value, n] of needles) {
          if (found.has(n.kind)) continue;
          if (n.kind === "card") {
            squeezed = squeezed === null ? text.replace(/[\s-]/g, "") : squeezed;
            if (squeezed.includes(value)) found.add("card");
          } else if (n.variants.some((v) => text.includes(v))) {
            found.add(n.kind);
          }
        }
      }
    }
    return found;
  }

  function bodyTexts(body, late) {
    const out = [];
    try {
      if (body == null) return out;
      if (typeof body === "string") out.push(body);
      else if (body instanceof URLSearchParams) out.push(body.toString());
      else if (body instanceof FormData) {
        const parts = [];
        for (const [k, v] of body) if (typeof v === "string") parts.push(k + "=" + v);
        out.push(parts.join("\n"));
      } else if (body instanceof Blob) {
        if (body.size < 300000) body.text().then((t) => late([t])).catch(() => {});
      } else if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
        if (body.byteLength < 300000) out.push(new TextDecoder().decode(body));
      }
    } catch (_) {}
    return out;
  }

  // ---------------------------------------------------------- the verdict

  const sent = new Set();
  function emit(signal) {
    const key = [signal.type, signal.data, signal.via, signal.dest].join("|");
    if (sent.has(key) || sent.size > 60) return;
    sent.add(key);
    try { dispatch.call(document, new CE(channel, { detail: toJSON(signal) })); } catch (_) {}
  }

  function judge(via, url, texts) {
    const destSite = siteOf(url.hostname);
    const cleartext = (url.protocol === "http:" || url.protocol === "ws:") && !LOCAL.test(url.hostname);
    for (const kind of kindsIn(texts)) {
      if (destSite !== SELF) {
        if (!expected(kind, url.hostname)) emit({ type: "exfil", level: "red", data: kind, via, dest: url.host });
      } else if (cleartext && !insecurePage) {
        emit({ type: "cleartext", level: "red", data: kind, via, dest: url.host });
      }
    }
  }

  // Called from every outbound hook. Cheap when nothing sensitive has been typed.
  function inspect(via, rawUrl, body) {
    if (!needles.size) return;
    let url;
    try { url = new URL(String(rawUrl), location.href); } catch (_) { return; }
    if (!/^(https?|wss?):$/.test(url.protocol)) return;
    if (siteOf(url.hostname) === SELF && !/^(http|ws):$/.test(url.protocol)) return;   // first-party over TLS
    const texts = [url.pathname + url.search + url.hash, ...bodyTexts(body, (t) => judge(via, url, t))];
    judge(via, url, texts);
  }

  // ---------------------------------------------------------------- hooks

  function hook(obj, name, make) {
    try {
      const original = obj && obj[name];
      if (typeof original !== "function") return;
      const wrapped = make(original);
      try { wrapped.toString = () => Function.prototype.toString.call(original); } catch (_) {}
      obj[name] = wrapped;
    } catch (_) {}
  }
  const guard = (fn) => { try { fn(); } catch (_) {} };

  hook(window, "fetch", (orig) => function fetch(input, init) {
    guard(() => {
      if (!needles.size) return;
      const isReq = typeof Request === "function" && input instanceof Request;
      const url = isReq ? input.url : String(input);
      if (init && init.body != null) inspect("fetch", url, init.body);
      else {
        inspect("fetch", url, null);
        if (isReq && input.method !== "GET" && !input.bodyUsed) {
          input.clone().text().then((t) => inspect("fetch", url, t)).catch(() => {});
        }
      }
    });
    return orig.apply(this, arguments);
  });

  const xhrUrl = new WeakMap();
  hook(XMLHttpRequest.prototype, "open", (orig) => function open(method, url) {
    guard(() => xhrUrl.set(this, String(url)));
    return orig.apply(this, arguments);
  });
  hook(XMLHttpRequest.prototype, "send", (orig) => function send(body) {
    guard(() => inspect("XHR", xhrUrl.get(this) || "", body));
    return orig.apply(this, arguments);
  });

  hook(Navigator.prototype, "sendBeacon", (orig) => function sendBeacon(url, data) {
    guard(() => inspect("beacon", url, data));
    return orig.apply(this, arguments);
  });

  if (typeof WebSocket === "function") {
    hook(WebSocket.prototype, "send", (orig) => function send(data) {
      guard(() => inspect("WebSocket", this.url, data));
      return orig.apply(this, arguments);
    });
  }

  // WebRTC data channels have no URL: any sensitive value sent to a peer counts.
  if (typeof RTCDataChannel === "function") {
    hook(RTCDataChannel.prototype, "send", (orig) => function send(data) {
      guard(() => {
        if (!needles.size) return;
        const report = (texts) => {
          for (const kind of kindsIn(texts)) {
            emit({ type: "exfil", level: "red", data: kind, via: "WebRTC", dest: "a peer connection" });
          }
        };
        report(bodyTexts(data, report));
      });
      return orig.apply(this, arguments);
    });
  }

  // Requests made by pointing an element at a URL: new Image().src = "https://evil/?d=…"
  for (const [proto, via] of [[HTMLImageElement.prototype, "image request"], [HTMLScriptElement.prototype, "script request"],
                              [HTMLIFrameElement.prototype, "frame request"]]) {
    guard(() => {
      const d = Object.getOwnPropertyDescriptor(proto, "src");
      if (!d || !d.set) return;
      Object.defineProperty(proto, "src", {
        configurable: true, enumerable: d.enumerable, get: d.get,
        set(value) { guard(() => inspect(via, value, null)); return d.set.call(this, value); },
      });
    });
  }
  hook(Element.prototype, "setAttribute", (orig) => function setAttribute(name, value) {
    if (needles.size && (name === "src" || name === "href")) guard(() => inspect("element request", value, null));
    return orig.apply(this, arguments);
  });

  // Forms: a normal submit, and form.submit() from script.
  function checkForm(form, via) {
    if (!(form instanceof HTMLFormElement)) return;
    const values = [];
    for (const el of form.elements) {
      note(el);
      if (typeof el.value === "string" && el.value) values.push(el.value);
    }
    inspect(via, new URL(form.getAttribute("action") || "", location.href).href, values.join("\n"));
  }
  listen.call(document, "submit", (e) => guard(() => checkForm(e.target, "form")), true);
  hook(HTMLFormElement.prototype, "submit", (orig) => function submit() {
    guard(() => checkForm(this, "form"));
    return orig.apply(this, arguments);
  });

  // Skimmers that redirect through their own server with the data in the URL.
  guard(() => {
    if (window.navigation && navigation.addEventListener) {
      navigation.addEventListener("navigate", (e) => guard(() => {
        if (e.destination && !e.destination.sameDocument) inspect("redirect", e.destination.url, null);
      }));
    }
  });
  hook(window, "open", (orig) => function open(url) {
    if (url) guard(() => inspect("new window", url, null));
    return orig.apply(this, arguments);
  });

  // -------------------------------------------------- clipboard (ClickFix)

  const COMMAND = new RegExp([
    "(?:curl|wget)\\s[^\\n|]*\\|\\s*(?:sudo\\s+)?(?:/bin/)?(?:ba|z)?sh\\b",
    "(?:ba|z)?sh\\s+-c\\s+[\"']?\\$\\(\\s*(?:curl|wget)",
    "osascript\\s+-e",
    "powershell(?:\\.exe)?\\s[^\\n]*(?:-e(?:nc(?:odedcommand)?)?\\s|iex|invoke-(?:expression|webrequest)|downloadstring)",
    "mshta(?:\\.exe)?\\s+https?:",
    "\\bcmd(?:\\.exe)?\\s+/c\\s",
    "base64\\s+(?:-d|-D|--decode)\\b[^\\n]*\\|\\s*(?:ba|z)?sh",
    "\\becho\\s+[\"']?[A-Za-z0-9+/=]{40,}[\"']?\\s*\\|",
  ].join("|"), "i");
  const OBFUSCATED = /base64\s+(?:-d|-D|--decode)|-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|[A-Za-z0-9+/]{80,}={0,2}|frombase64string|(?:\\x[0-9a-f]{2}){4,}/i;
  const squash = (s) => String(s).replace(/\s+/g, " ").trim();

  function clipboard(text) {
    if (typeof text !== "string" || text.length < 12 || !COMMAND.test(text)) return;
    const obfuscated = OBFUSCATED.test(text);
    // A documentation page whose copy button copies the command it visibly shows is normal.
    const shown = document.body && text.length < 4000 && squash(document.body.innerText).includes(squash(text));
    if (shown && !obfuscated) return;
    const host = (text.match(/https?:\/\/([a-z0-9.-]+)/i) || [])[1] || "";
    emit({ type: "clipboard", level: "red", data: obfuscated ? "obfuscated" : "hidden", via: "clipboard", dest: host });
  }

  if (typeof Clipboard === "function") {
    hook(Clipboard.prototype, "writeText", (orig) => function writeText(text) {
      guard(() => clipboard(text));
      return orig.apply(this, arguments);
    });
    hook(Clipboard.prototype, "write", (orig) => function write(items) {
      guard(() => {
        for (const item of items || []) {
          if (item.types && item.types.includes("text/plain")) {
            item.getType("text/plain").then((b) => b.text()).then(clipboard).catch(() => {});
          }
        }
      });
      return orig.apply(this, arguments);
    });
  }
  hook(DataTransfer.prototype, "setData", (orig) => function setData(type, data) {
    if (/^text/i.test(String(type))) guard(() => clipboard(data));
    return orig.apply(this, arguments);
  });
  hook(Document.prototype, "execCommand", (orig) => function execCommand(command) {
    if (String(command).toLowerCase() === "copy") {
      guard(() => {
        const a = document.activeElement;
        let text = String(getSelection() || "");
        if (!text && a && typeof a.value === "string") text = a.value.substring(a.selectionStart || 0, a.selectionEnd || a.value.length);
        clipboard(text);
      });
    }
    return orig.apply(this, arguments);
  });
})();
