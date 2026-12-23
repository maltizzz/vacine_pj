// Vacine Watch: the words. Shared by the background worker (notifications, in-page warning) and the popup.
"use strict";

const WHAT = { password: "password", card: "card number" };

function describeSignal(s) {
  const what = WHAT[s.data] || "data";
  switch (s.type) {
    case "exfil":
      return {
        title: `Your ${what} is leaving ${s.page}`,
        body: `A script on this page sent what you typed into a ${what} field to ${s.dest} (${s.via}). ` +
              `That is a different site from the one you are on.`,
        advice: s.data === "card"
          ? "Do not complete the payment. If you already did, call your card issuer."
          : "Do not continue. If you already signed in, change this password from another device.",
      };
    case "cleartext":
      return {
        title: `Your ${what} was sent without encryption`,
        body: `${s.dest} received it over plain http (${s.via}). Anyone on the network path can read it.`,
        advice: "Treat it as exposed and change it.",
      };
    case "insecure-page":
      return {
        title: `This page asks for a ${what} without HTTPS`,
        body: `${s.page} is not encrypted, so whatever you type can be read or altered on the way.`,
        advice: "Do not type it here.",
      };
    case "clipboard":
      return {
        title: s.data === "obfuscated" ? "This page put a disguised command on your clipboard"
                                       : "This page put a command on your clipboard that it does not show you",
        body: "It was copied by the page, not by you" + (s.dest ? `, and it downloads from ${s.dest}` : "") +
              ". 'Paste this into Terminal to verify you are human' is how infostealers get installed.",
        advice: "Do not paste it anywhere. Close the tab.",
      };
    default:
      return { title: "Something unusual happened on this page", body: "", advice: "" };
  }
}
