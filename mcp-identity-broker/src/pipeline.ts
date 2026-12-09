import type { BrokerConfig } from "./config.js";
import type { RelayHub } from "./relay/hub.js";
import { confluencePat } from "./strategies/confluencePat.js";
import { pkiRelay } from "./strategies/pkiRelay.js";
import {
  type CallContext,
  type FetchResult,
  type SearchHit,
  type Strategy,
  StrategyError,
} from "./strategies/types.js";

/** Picks the right adapter per app and fans search out across all of them. */
export class Pipeline {
  private readonly strategies: Record<string, Strategy>;

  constructor(
    private readonly config: BrokerConfig,
    hub: RelayHub,
  ) {
    this.strategies = {
      "confluence-pat": confluencePat,
      "pki-relay": pkiRelay(hub),
    };
  }

  private strategyFor(appName: string): { app: CallContext["app"]; strat: Strategy } {
    const app = this.config.apps[appName];
    if (!app) throw new StrategyError(`Unknown app '${appName}'`, appName);
    const strat = this.strategies[app.strategy];
    if (!strat) throw new StrategyError(`No adapter for '${app.strategy}'`, appName);
    return { app, strat };
  }

  /** Search every configured app as this user, in parallel, and merge. */
  async search(
    userId: string,
    headers: CallContext["headers"],
    query: string,
  ): Promise<{ hits: SearchHit[]; errors: string[] }> {
    const results = await Promise.allSettled(
      Object.keys(this.config.apps).map(async (appName) => {
        const { app, strat } = this.strategyFor(appName);
        return strat.search({ userId, appName, app, headers }, query);
      }),
    );

    const hits: SearchHit[] = [];
    const errors: string[] = [];
    results.forEach((r, i) => {
      const appName = Object.keys(this.config.apps)[i];
      if (r.status === "fulfilled") hits.push(...r.value);
      // A broken app drops out of results with a note, rather than failing the whole search.
      else errors.push(`${appName}: ${describe(r.reason)}`);
    });
    return { hits, errors };
  }

  async fetch(
    userId: string,
    headers: CallContext["headers"],
    appName: string,
    id: string,
  ): Promise<FetchResult> {
    const { app, strat } = this.strategyFor(appName);
    return strat.fetch({ userId, appName, app, headers }, id);
  }
}

function describe(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}
