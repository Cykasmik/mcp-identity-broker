import type { HTMLElement } from "node-html-parser";
import type { MappingConfig } from "./config.js";
import { type Doc, htmlToText } from "./formats.js";
import { absolute } from "./templates.js";

export interface Hit { id: string; title: string; url?: string; snippet?: string }
export interface Item { title?: string; url?: string; content: string }

const HL = /@@@(end)?hl@@@|<\/?(em|strong|b|mark|span[^>]*)>/gi;
const clean = (s: unknown, strip = true) => {
  if (s === undefined || s === null) return undefined;
  const t = typeof s === "object" ? JSON.stringify(s) : String(s);
  return (strip ? t.replace(HL, "") : t).replace(/\s+/g, " ").trim() || undefined;
};

/**
 * Read "a.b.c" from an object: "x|y" alternatives, numeric indexes, "#text" for XML, and
 * "list[Key=Title]" to pick from key/value arrays (SharePoint search Cells, SOAP property bags).
 */
export function get(obj: unknown, path: string | undefined): unknown {
  if (!path) return undefined;
  for (const alt of path.split("|")) {
    let cur: any = obj;
    for (const raw of alt.trim().split(".")) {
      if (cur === undefined || cur === null) break;
      const sel = /^(.*?)\[([\w@#-]+)=([^\]]*)\]$/.exec(raw);
      const part = sel ? sel[1] : raw;
      if (part) cur = Array.isArray(cur) && !/^\d+$/.test(part) ? cur[0]?.[part] : cur[part];
      if (sel) cur = Array.isArray(cur) ? cur.find((x: any) => String(x?.[sel[2]]) === sel[3]) : String(cur?.[sel[2]]) === sel[3] ? cur : undefined;
    }
    if (cur !== undefined && cur !== null && cur !== "") {
      if (typeof cur === "object" && !Array.isArray(cur) && "#text" in cur) return cur["#text"];
      return cur;
    }
  }
  return undefined;
}

const asArray = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]);

// ---- heuristics, shared with appcheck: used when an app isn't mapped in config -------------
const ID = [/^id$/i, /^uri$/i, /^key$/i, /^recordid$/i, /id$/i, /uri$/i, /number(\.value)?$/i];
const TITLE = [/^title$/i, /^name$/i, /title(\.value|\.#text)?$/i, /name(\.value)?$/i, /^subject$/i, /^displayname$/i, /^summary$/i];
const URL_ = [/^url$/i, /^href$/i, /^link$/i, /url$/i, /^_links\.webui$/i];
const SNIP = [/^snippet$/i, /^excerpt$/i, /^description$/i, /summary$/i, /description$/i];

function findList(n: unknown, path = "", depth = 0): { path: string; items: Record<string, unknown>[] } | null {
  if (Array.isArray(n)) {
    const objs = n.filter((x) => x && typeof x === "object" && !Array.isArray(x)) as Record<string, unknown>[];
    return objs.length ? { path, items: objs } : null;
  }
  if (!n || typeof n !== "object" || depth >= 4) return null;
  for (const [k, v] of Object.entries(n)) {
    const r = findList(v, path ? `${path}.${k}` : k, depth + 1);
    if (r) return r;
  }
  // XML: a single repeated element parses as an object, not an array
  return null;
}
function flatKeys(o: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(o)) {
    if (v && typeof v === "object" && !Array.isArray(v)) {
      for (const [k2, v2] of Object.entries(v as object)) if (typeof v2 !== "object") out.push(`${k}.${k2}`);
    } else if (!Array.isArray(v)) out.push(k);
  }
  return out;
}
const pick = (keys: string[], pats: RegExp[]) => {
  for (const p of pats) for (const k of keys) if (p.test(k)) return k;
  return undefined;
};

export function guessMapping(data: unknown): MappingConfig & { list: string } | null {
  const l = findList(data);
  if (!l) return null;
  const keys = flatKeys(l.items[0]);
  return { list: l.path, id: pick(keys, ID), title: pick(keys, TITLE), url: pick(keys, URL_), snippet: pick(keys, SNIP) };
}

// ---- search results --------------------------------------------------------------------------
export function mapHits(doc: Doc, m: MappingConfig | undefined, base: string): Hit[] {
  const strip = m?.stripHighlights !== false;
  if (doc.kind === "json" || doc.kind === "xml") {
    const mm = m?.list ? m : { ...guessMapping(doc.data), ...m };
    if (!mm?.list && mm?.list !== "") return [];
    const rows = asArray(mm.list === "" ? doc.data : get(doc.data, mm.list));
    return rows
      .map((r, i) => ({
        id: clean(get(r, mm.id ?? "id"), false) ?? String(i),
        title: clean(get(r, mm.title ?? "title|name"), strip) ?? "(untitled)",
        url: absolute(base, clean(get(r, mm.url ?? "url"), false)),
        snippet: clean(get(r, mm.snippet ?? "snippet|summary|excerpt"), strip),
      }))
      .filter((h) => h.id);
  }
  if (doc.kind === "html" && m?.list) {
    return doc.root.querySelectorAll(m.list).map((row, i) => ({
      id: htmlField(row, m.id) ?? String(i),
      title: htmlField(row, m.title) ?? (clean(row.text) ?? "(untitled)").slice(0, 120),
      url: absolute(base, htmlField(row, m.url ?? "a@href")),
      snippet: htmlField(row, m.snippet),
    }));
  }
  return [];
}

/** HTML field spec: "css" (text), "@attr" (row attribute), "css@attr" (attribute of a child). */
function htmlField(row: HTMLElement, spec: string | undefined): string | undefined {
  if (!spec) return undefined;
  for (const alt of spec.split("|")) {
    const [sel, attr] = alt.includes("@") ? [alt.slice(0, alt.indexOf("@")), alt.slice(alt.indexOf("@") + 1)] : [alt, ""];
    const el = sel ? row.querySelector(sel) : row;
    const v = el ? (attr ? el.getAttribute(attr) : el.text) : undefined;
    const c = clean(v);
    if (c) return c;
  }
  return undefined;
}

// ---- a single item ---------------------------------------------------------------------------
export function mapItem(doc: Doc, m: MappingConfig | undefined, base: string): Item {
  switch (doc.kind) {
    case "pdf":
      return { content: doc.text };
    case "binary":
      return { content: `[${doc.contentType} document, ${doc.bytes} bytes: not a format the broker can read]` };
    case "text":
      return { content: doc.text };
    case "html": {
      const sel = m?.content && m.content !== "*" ? doc.root.querySelector(m.content) : null;
      return {
        title: (m?.title ? htmlField(doc.root, m.title) : undefined) ?? clean(doc.root.querySelector("title")?.text),
        content: htmlToText(sel ?? doc.root.querySelector("main") ?? doc.root.querySelector("body") ?? doc.root),
      };
    }
    default: {
      const d = doc.data;
      const title = clean(get(d, m?.title ?? "title|name|Title|RecordTitle.Value|Results.0.RecordTitle.Value"));
      const url = absolute(base, clean(get(d, m?.url ?? "url|_links.webui"), false));
      let content: string;
      if (m?.content && m.content !== "*") {
        const c = get(d, m.content);
        content = typeof c === "string" ? (m.contentFormat === "html" || /<\w+[^>]*>/.test(c) ? htmlToText(c) : c) : JSON.stringify(c, null, 2);
      } else content = JSON.stringify(d, null, 2);
      return { title, url, content };
    }
  }
}
