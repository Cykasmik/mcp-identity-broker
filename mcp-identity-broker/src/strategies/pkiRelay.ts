import { fill } from "../config.js";
import { RelayError, type RelayHub } from "../relay/hub.js";
import {
  type CallContext,
  type FetchResult,
  type SearchHit,
  type Strategy,
  StrategyError,
} from "./types.js";

/**
 * Apps gated by the user's Entrust browser cert. The broker holds no credential;
 * it asks the user's own browser to make the call (see RelayHub). Read-only.
 *
 * The app's own PKI check sees the user's real cert and applies that user's
 * entitlements, so the broker never reproduces anyone's access logic.
 */
export function pkiRelay(hub: RelayHub): Strategy {
  return {
    async search(ctx, query): Promise<SearchHit[]> {
      const url = `${ctx.app.baseUrl}${fill(ctx.app.search.path, { query })}`;
      const res = await relay(hub, ctx, url);
      const data = safeJson(res.body);
      const rows: any[] = data?.results ?? data?.items ?? [];
      return rows.map((r, i) => ({
        source: ctx.appName,
        id: String(r.id ?? r.recordId ?? i),
        title: String(r.title ?? r.name ?? r.id ?? "(untitled)"),
        url: r.url,
        snippet: r.snippet ?? r.summary,
      }));
    },

    async fetch(ctx, id): Promise<FetchResult> {
      const url = `${ctx.app.baseUrl}${fill(ctx.app.fetch.path, { id })}`;
      const res = await relay(hub, ctx, url);
      const data = safeJson(res.body);
      return {
        source: ctx.appName,
        id,
        title: data?.title ?? data?.name,
        url: data?.url,
        content: typeof data === "object" ? JSON.stringify(data, null, 2) : res.body,
      };
    },
  };
}

async function relay(hub: RelayHub, ctx: CallContext, url: string) {
  try {
    const res = await hub.dispatch(ctx.userId, {
      url,
      method: "GET",
      // Marker so the app's logs can tell an agent-mediated read from a direct one.
      headers: { "X-Acting-Via": "mcp-identity-broker" },
    });
    if (res.status === 401 || res.status === 403) {
      throw new StrategyError(
        `${ctx.appName} denied the request as you (${res.status}).`,
        ctx.appName,
        true,
      );
    }
    if (res.status >= 400) {
      throw new StrategyError(`${ctx.appName} error ${res.status}`, ctx.appName);
    }
    return res;
  } catch (e) {
    if (e instanceof RelayError) {
      // Turn relay-layer failures into a clear, user-facing reason.
      const hint =
        e.kind === "cors"
          ? `${ctx.appName} did not allow the LibreChat origin (CORS). This app needs its owner to allow-list your origin.`
          : e.message;
      throw new StrategyError(hint, ctx.appName, e.kind === "offline");
    }
    throw e;
  }
}

function safeJson(body: string): any {
  try {
    return JSON.parse(body);
  } catch {
    return null;
  }
}
