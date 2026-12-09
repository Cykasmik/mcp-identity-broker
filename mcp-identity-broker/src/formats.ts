import { XMLParser } from "fast-xml-parser";
import { parse as parseHtml, type HTMLElement } from "node-html-parser";
import { extractText, getDocumentProxy } from "unpdf";
import { BrokerError } from "./errors.js";

/** A response body, decoded into whatever shape it really is (not what the app claims). */
export type Doc =
  | { kind: "json"; data: unknown }
  | { kind: "xml"; data: unknown }
  | { kind: "html"; root: HTMLElement; raw: string }
  | { kind: "text"; text: string }
  | { kind: "pdf"; text: string; pages: number }
  | { kind: "binary"; contentType: string; bytes: number };

export interface RawBody {
  contentType: string;
  text?: string;      // textual bodies
  base64?: string;    // binary bodies (PDF, Office, images)
  bytes: number;
}

const xml = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@",
  removeNSPrefix: true,          // <s:Envelope> -> Envelope, so paths survive namespace churn
  parseTagValue: false,          // keep ids like 00123 as strings
  trimValues: true,
  processEntities: { enabled: true, maxEntityCount: 50, maxEntitySize: 1000, maxExpandedLength: 100000 },
});

export async function decode(body: RawBody, declared: string): Promise<Doc> {
  const ct = (body.contentType || "").toLowerCase();
  const fmt = declared !== "auto" ? declared : sniff(ct, body);
  if (fmt === "pdf") {
    if (!body.base64) throw new BrokerError("unsupported", "Expected a PDF but received text.");
    try {
      const pdf = await getDocumentProxy(new Uint8Array(Buffer.from(body.base64, "base64")));
      const { text, totalPages } = await extractText(pdf, { mergePages: true });
      await pdf.loadingTask.destroy();
      return { kind: "pdf", text, pages: totalPages };
    } catch (e) {
      throw new BrokerError("unsupported", `Could not read the PDF (${(e as Error).message}).`);
    }
  }
  if (body.base64 && fmt !== "text") return { kind: "binary", contentType: ct || "unknown", bytes: body.bytes };
  const text = body.text ?? Buffer.from(body.base64 ?? "", "base64").toString("utf8");
  if (fmt === "json") {
    try {
      return { kind: "json", data: JSON.parse(text.replace(/^\)\]\}',?\s*/, "")) }; // strip XSSI prefix some apps add
    } catch {
      return looksHtml(text) ? html(text) : { kind: "text", text };
    }
  }
  if (fmt === "xml") {
    try {
      return { kind: "xml", data: xml.parse(text) };
    } catch {
      return { kind: "text", text };
    }
  }
  if (fmt === "html") return html(text);
  return { kind: "text", text };
}

function sniff(ct: string, body: RawBody): string {
  if (ct.includes("pdf")) return "pdf";
  if (body.base64) return ct.includes("text") ? "text" : "binary";
  const head = (body.text ?? "").trimStart().slice(0, 200);
  if (ct.includes("json") || /^[[{]/.test(head)) return "json";
  if (ct.includes("html") || looksHtml(head)) return "html";
  if (ct.includes("xml") || head.startsWith("<?xml") || /^<[A-Za-z][\w:.-]*[\s>]/.test(head)) return "xml";
  return "text";
}
const looksHtml = (s: string) => /^\s*(<!doctype html|<html|<head|<body)/i.test(s);
const html = (raw: string): Doc => ({ kind: "html", root: parseHtml(raw, { blockTextElements: { script: false, style: false, noscript: false } }), raw });

export function htmlToText(input: string | HTMLElement): string {
  const root = typeof input === "string" ? parseHtml(input, { blockTextElements: { script: false, style: false } }) : input;
  return root.structuredText.replace(/\u00a0/g, " ").replace(/\n{3,}/g, "\n\n").trim();
}

/**
 * Recognise pages that mean "this isn't data": a login form, SSO gateway, IE-only page,
 * or an app that only talks over WebSockets. Returns a classified error or null.
 */
export function classifyPage(doc: Doc, title: string, app: string, url: string): BrokerError | null {
  if (doc.kind !== "html") return null;
  const raw = doc.raw.slice(0, 200_000);
  const gateway = ssoGateway(raw, url);
  if (gateway || /<input[^>]+(type=["']?password|autocomplete=["']?one-time-code)/i.test(raw) || /j_security_check|login\.fcc|pkmslogin|SAMLRequest|SAMLResponse|name=["']?wresult/i.test(raw))
    return new BrokerError("login_required", `${title} wants you to sign in${gateway ? ` (${gateway})` : ""}. Open ${url.split("?")[0]} in a browser tab, sign in, then ask again.`, app, { loginUrl: url });
  if (/X-UA-Compatible[^>]+IE=(5|7|8|9|10|EmulateIE)/i.test(raw) || /new\s+ActiveXObject|document\.all\s*&&|<object[^>]+classid=/i.test(raw))
    return new BrokerError("unsupported", `${title} is an Internet Explorer-era page (IE mode / ActiveX). It returned a page, not data, so it can't be read this way.`, app);
  if (/signalr|\/signalr\/hubs|new\s+WebSocket\(|stomp\.js|sockjs/i.test(raw) && !/<table|<li/i.test(raw))
    return new BrokerError("unsupported", `${title} loads its data over a live connection (WebSockets/SignalR), not plain requests. It needs a dedicated adapter.`, app);
  return null;
}

export function ssoGateway(raw: string, url = ""): string | null {
  const s = raw + " " + url;
  if (/siteminderagent|SMSESSION|login\.fcc/i.test(s)) return "SiteMinder single sign-on";
  if (/pkmslogin|PD-S-SESSION-ID|webseal/i.test(s)) return "IBM WebSEAL single sign-on";
  if (/my\.policy|MRHSession|F5_ST|\/vdesk\//i.test(s)) return "F5 access gateway";
  if (/PA\.[A-Za-z]+|pingaccess|\/pa\/oidc/i.test(s)) return "PingAccess";
  if (/\/adfs\/ls|wa=wsignin|wsfed/i.test(s)) return "ADFS";
  if (/login\.microsoftonline\.com|login\.windows\.net/i.test(s)) return "Microsoft Entra ID";
  if (/Shibboleth\.sso|\/idp\/profile\/SAML2/i.test(s)) return "Shibboleth";
  if (/SAMLRequest|SAMLResponse|\/saml2?\//i.test(s)) return "SAML single sign-on";
  if (/response_type=|\/protocol\/openid-connect\/|\/oauth2?\/authorize/i.test(s)) return "OpenID Connect sign-in";
  return null;
}
