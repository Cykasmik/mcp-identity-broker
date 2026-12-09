import type { AppConfig } from "../config.js";

/** Everything an adapter needs to act as one user against one app, for one call. */
export interface CallContext {
  userId: string;
  appName: string;
  app: AppConfig;
  /** Raw per-request headers from LibreChat (carries the user's PAT, etc.). */
  headers: Record<string, string | undefined>;
}

export interface SearchHit {
  source: string; // app name, so the model/user can see where a result came from
  id: string;
  title: string;
  url?: string;
  snippet?: string;
}

export interface FetchResult {
  source: string;
  id: string;
  title?: string;
  url?: string;
  content: string;
}

/**
 * One interface, many implementations. A strategy is READ-ONLY by contract:
 * search + fetch only. No write path exists in the broker.
 */
export interface Strategy {
  search(ctx: CallContext, query: string): Promise<SearchHit[]>;
  fetch(ctx: CallContext, id: string): Promise<FetchResult>;
}

export class StrategyError extends Error {
  constructor(
    message: string,
    readonly app: string,
    readonly reauth = false, // true => tell the user to re-link / re-auth
  ) {
    super(message);
  }
}
