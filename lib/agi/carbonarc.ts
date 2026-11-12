import "server-only";

/**
 * Carbon Arc ontology client.
 *
 * Endpoints used (v2, https://api.carbonarc.co):
 *   GET /v2/ontology/entities/{entity_id}?entity_representation=…
 *   GET /v2/ontology/entity/{entity_id}/insights?entity_representation=…
 *   GET /v2/ontology/insight/{insight_id}/entities?page=&size=&entity_representation=
 *
 * The token stays server-side and is never returned in a response or an error
 * message. Nothing in the request-inspection path imports this module.
 */

export class CarbonArcError extends Error {
  readonly status: number;
  readonly path: string;

  constructor(message: string, status: number, path: string) {
    super(message);
    this.name = "CarbonArcError";
    this.status = status;
    this.path = path;
  }
}

export interface CarbonArcConfig {
  configured: boolean;
  host: string;
  timeoutMs: number;
  tokenEnv: string;
  /** Present only when configured; never serialise this. */
  token?: string;
}

export function carbonArcConfig(env: Record<string, string | undefined> = process.env): CarbonArcConfig {
  const tokenEnv = env.CARBON_ARC_TOKEN_ENV || "CARBON_ARC_TOKEN";
  // The docs' Python SDK examples use CARBONARC_TOKEN; accept either spelling.
  const token = env[tokenEnv] || env.CARBON_ARC_TOKEN || env.CARBONARC_TOKEN || "";
  const host = (env.CARBON_ARC_HOST || "https://api.carbonarc.co").replace(/\/+$/, "");
  const timeout = Number(env.CARBON_ARC_TIMEOUT_MS);
  return {
    configured: token.length > 0,
    host,
    timeoutMs: Number.isFinite(timeout) && timeout > 0 ? timeout : 12_000,
    tokenEnv,
    token: token || undefined,
  };
}

export interface EntitySummary {
  carc_id?: number;
  carc_name?: string;
  entity_label?: string;
  entity_representation_name?: string;
  entity_representation_label?: string;
  entity_domain?: string;
  [key: string]: unknown;
}

export interface EntityList {
  entities?: EntitySummary[];
  items?: EntitySummary[];
  total?: number;
  page?: number;
  size?: number;
  [key: string]: unknown;
}

export interface InsightSummary {
  insight_id?: number;
  insight_label?: string;
  insight_name?: string;
  [key: string]: unknown;
}

export interface InsightList {
  insights?: InsightSummary[];
  items?: InsightSummary[];
  total?: number;
  [key: string]: unknown;
}

export interface ClientOptions {
  env?: Record<string, string | undefined>;
  fetchImpl?: typeof fetch;
  host?: string;
  token?: string;
  timeoutMs?: number;
}

export interface CarbonArcClient {
  configured: boolean;
  host: string;
  getEntity(entityId: number, representation: string): Promise<EntitySummary>;
  insightsForEntity(entityId: number, representation: string, opts?: { search?: string; limit?: number; minScore?: number }): Promise<InsightList>;
  entitiesForInsight(insightId: number, opts?: { page?: number; size?: number; representation?: string }): Promise<EntityList>;
  searchEntities(search: string, opts?: { page?: number; size?: number }): Promise<EntityList>;
}

export function createCarbonArc(opts: ClientOptions = {}): CarbonArcClient {
  const base = carbonArcConfig(opts.env);
  const host = (opts.host || base.host).replace(/\/+$/, "");
  const token = opts.token ?? base.token;
  const timeoutMs = opts.timeoutMs ?? base.timeoutMs;
  const doFetch = opts.fetchImpl ?? fetch;

  async function request<T>(path: string, query: Record<string, string | number | undefined> = {}): Promise<T> {
    if (!token) {
      throw new CarbonArcError(`Carbon Arc token is not configured (${base.tokenEnv})`, 0, path);
    }
    const url = new URL(host + path);
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== "") url.searchParams.set(key, String(value));
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res: Response;
    try {
      res = await doFetch(url.toString(), {
        method: "GET",
        headers: { authorization: `Bearer ${token}`, accept: "application/json" },
        signal: controller.signal,
        cache: "no-store",
      });
    } catch (e) {
      const aborted = e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError");
      throw new CarbonArcError(aborted ? `Carbon Arc timed out after ${timeoutMs}ms` : "Carbon Arc request failed", 0, path);
    } finally {
      clearTimeout(timer);
    }

    if (res.status === 401 || res.status === 403) {
      throw new CarbonArcError(`Carbon Arc rejected the token (HTTP ${res.status})`, res.status, path);
    }
    if (res.status === 404) {
      throw new CarbonArcError("Carbon Arc has no data for that entity or insight", 404, path);
    }
    if (!res.ok) {
      throw new CarbonArcError(`Carbon Arc returned HTTP ${res.status}`, res.status, path);
    }
    try {
      return (await res.json()) as T;
    } catch {
      throw new CarbonArcError("Carbon Arc returned a body that is not JSON", res.status, path);
    }
  }

  return {
    configured: Boolean(token),
    host,
    getEntity: (entityId, representation) =>
      request<EntitySummary>(`/v2/ontology/entities/${entityId}`, { entity_representation: representation }),
    insightsForEntity: (entityId, representation, o = {}) =>
      request<InsightList>(`/v2/ontology/entity/${entityId}/insights`, {
        entity_representation: representation,
        search: o.search,
        limit: o.limit,
        min_score: o.minScore,
      }),
    entitiesForInsight: (insightId, o = {}) =>
      request<EntityList>(`/v2/ontology/insight/${insightId}/entities`, {
        page: o.page,
        size: o.size,
        entity_representation: o.representation,
      }),
    searchEntities: (search, o = {}) =>
      request<EntityList>("/v2/ontology/internal/entities", { search, page: o.page, size: o.size }),
  };
}
