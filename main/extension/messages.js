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
    case "lookalike":
      return {
        title: "This address is written with lookalike letters",
        body: `${s.dest} is how the browser really reads it. ` + (s.data === "mixed"
          ? "The name mixes ordinary letters with letters from another alphabet that look the same."
          : "The name is made of letters from another alphabet that look like ordinary ones.") +
          " That is how a fake site passes for a familiar one.",
        advice: "Do not sign in or pay here. Open the real site from a bookmark or by typing its name.",
      };
    case "ai-exfil":
      return {
        title: "An AI answer is sending text to another site",
        body: `The answer on ${s.page} loaded an image from ${s.dest} with sentences packed into its address. ` +
              "That is how a poisoned document makes an assistant leak what it knows.",
        advice: "Stop the conversation. Treat what you and the assistant wrote in it as exposed, and remove the file or page it had just read.",
      };
    case "weak-token":
      return s.data === "alg-none" ? {
        title: `${s.page} keeps an unsigned sign-in token`,
        body: `A token in its ${s.via} says "alg: none", which means nothing proves who issued it. Anyone could write one for any account.`,
        advice: "Do not trust this site with anything valuable. If it is your site, reject unsigned tokens on the server.",
      } : {
        title: `${s.page} keeps a sign-in token that never expires`,
        body: `A token in its ${s.via} has no expiry date. If it is ever copied, it keeps working.`,
        advice: "Sign out when you are done here. If it is your site, issue short-lived tokens.",
      };
    case "token-url":
      return {
        title: "A sign-in token is in this page's address",
        body: `The ${s.via} part of the address of ${s.page} carries a token. Addresses are kept in history and passed on to other sites.`,
        advice: "Do not share or screenshot this address. If it is your site, move the token out of the address.",
      };
    case "oauth":
      return s.data === "implicit" ? {
        title: "This sign-in sends the token back in the address",
        body: `The request asks for the token itself to be returned to ${s.dest || "the site"} in the address (the OAuth "implicit" flow), where history and other sites can see it.`,
        advice: "Low risk for a one-off sign-in. If it is your site, switch to the code flow with PKCE.",
      } : {
        title: "This sign-in request has no anti-forgery value",
        body: `The request that sent you here for ${s.dest || "another site"} has no "state" value, so that site cannot tell its own sign-in from one an attacker started.`,
        advice: "Check afterwards that you are signed in to your own account. If it is your site, add a state value.",
      };
    case "ai-hidden":
      return {
        title: "This page hides text addressed to AI assistants",
        body: `${s.page} contains instructions for an AI (${s.via}) that you cannot see. An assistant asked to read this page may follow them.`,
        advice: "Do not let an AI agent act on this page, and read its summary of it with suspicion.",
      };
    case "page-secret":
      return {
        title: "A secret key is visible in this page's code",
        body: `The scripts of ${s.page} contain what looks like a ${s.via}. Every visitor can read it.`,
        advice: "If it is your site, revoke the key now and keep the new one on the server.",
      };
    default:
      return { title: "Something unusual happened on this page", body: "", advice: "" };
  }
}
