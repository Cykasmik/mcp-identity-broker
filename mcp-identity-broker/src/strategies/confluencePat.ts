import { fill } from "../config.js";
import {
  type CallContext,
  type FetchResult,
  type SearchHit,
  type Strategy,
  StrategyError,
} from "./types.js";

/**
 * Confluence Data Center, acted-as the user via THEIR OWN Personal Access Token.
 * The PAT is minted by the user in their profile (no Confluence admin needed) and
 * injected per-call by LibreChat into app.patHeader. Confluence enforces that
 * user's own space/page permissions, so results never exceed what they can see.
 */
export const confluencePat: Strategy = {
  async search(ctx: CallContext, query: string): Promise<SearchHit[]> {
    const pat = readPat(ctx);
    const { app } = ctx;
    const cql = fill(app.search.cqlTemplate ?? 'text ~ "{query}"', { query });
    const url = `${app.baseUrl}${app.search.path}?cql=${encodeURIComponent(cql)}&limit=${app.search.limit ?? 15}`;

    const res = await fetch(url, { headers: bearer(pat) });
    assertOk(res, app.strategy === "confluence-pat" ? "confluence" : ctx.appName);

    const data = (await res.json()) as ConfluenceSearch;
    return (data.results ?? []).map((r) => ({
      source: ctx.appName,
      id: r.id,
      title: r.title,
      url: webUrl(app.baseUrl, r),
      snippet: r.excerpt,
    }));
  },

  async fetch(ctx: CallContext, id: string): Promise<FetchResult> {
    const pat = readPat(ctx);
    const { app } = ctx;
    const url = `${app.baseUrl}${fill(app.fetch.path, { id })}`;

    const res = await fetch(url, { headers: bearer(pat) });
    assertOk(res, ctx.appName);

    const r = (await res.json()) as ConfluenceContent;
    return {
      source: ctx.appName,
      id: r.id,
      title: r.title,
      url: webUrl(app.baseUrl, r),
      content: stripHtml(r.body?.storage?.value ?? ""),
    };
  },
};

function readPat(ctx: CallContext): string {
  const header = (ctx.app.patHeader ?? "X-Confluence-PAT").toLowerCase();
  const pat = ctx.headers[header];
  if (!pat) {
    throw new StrategyError(
      "No Confluence Personal Access Token on file. Add it under this server's settings in LibreChat.",
      ctx.appName,
      true,
    );
  }
  return pat;
}

const bearer = (pat: string) => ({
  Authorization: `Bearer ${pat}`,
  Accept: "application/json",
});

function assertOk(res: Response, app: string): void {
  if (res.ok) return;
  if (res.status === 401 || res.status === 403) {
    throw new StrategyError(
      `Confluence rejected the token (${res.status}). Re-issue your PAT.`,
      app,
      true,
    );
  }
  throw new StrategyError(`Confluence error ${res.status}`, app);
}

function webUrl(base: string, r: { _links?: { webui?: string } }): string | undefined {
  return r._links?.webui ? `${base}${r._links.webui}` : undefined;
}

// Minimal HTML -> text; swap for a real sanitiser if you need fidelity.
function stripHtml(html: string): string {
  return html
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

interface ConfluenceSearch {
  results?: Array<{
    id: string;
    title: string;
    excerpt?: string;
    _links?: { webui?: string };
  }>;
}
interface ConfluenceContent {
  id: string;
  title: string;
  body?: { storage?: { value?: string } };
  _links?: { webui?: string };
}
