import { readFileSync } from "node:fs";
import { parse } from "yaml";

export type Strategy = "confluence-pat" | "pki-relay";

export interface Endpoint {
  path: string;
  method?: "GET";
  cqlTemplate?: string;
  limit?: number;
}

export interface AppConfig {
  strategy: Strategy;
  baseUrl: string;
  patHeader?: string;
  search: Endpoint;
  fetch: Endpoint;
}

export interface BrokerConfig {
  apps: Record<string, AppConfig>;
  relay: { timeoutMs: number };
}

export function loadConfig(path = "apps.yaml"): BrokerConfig {
  const cfg = parse(readFileSync(path, "utf8")) as BrokerConfig;
  if (!cfg.apps) throw new Error("apps.yaml: missing 'apps'");
  cfg.relay ??= { timeoutMs: 20000 };
  return cfg;
}

/** Fill {placeholders} in a path/template from a values map, URL-encoding each value. */
export function fill(template: string, values: Record<string, string>): string {
  return template.replace(/\{(\w+)\}/g, (_, k) =>
    encodeURIComponent(values[k] ?? ""),
  );
}
