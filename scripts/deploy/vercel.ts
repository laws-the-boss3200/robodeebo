// Small Vercel REST API client for the deploy pipeline. Uses only fetch, so no
// extra dependency is needed.
import { DEPLOY, VERCEL_API } from "./lib";

export type VercelConfig = {
  token: string;
  projectId: string;
  teamId: string;
  apiBase: string;
};

export function readVercelConfig(env: Record<string, string | undefined> = process.env): VercelConfig {
  const token = env.VERCEL_TOKEN?.trim();
  if (!token) {
    throw new Error(
      "Missing VERCEL_TOKEN. Add a Vercel access token as a GitHub repo secret named VERCEL_TOKEN (Vercel -> Account Settings -> Tokens).",
    );
  }
  return {
    token,
    projectId: env.VERCEL_PROJECT_ID?.trim() || DEPLOY.projectId,
    teamId: env.VERCEL_TEAM_ID?.trim() || DEPLOY.teamId,
    apiBase: (env.VERCEL_API_BASE?.trim() || VERCEL_API).replace(/\/+$/, ""),
  };
}

export class VercelApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly body: string,
  ) {
    super(message);
    this.name = "VercelApiError";
  }
}

export type DeploymentState = {
  id: string;
  url: string;
  readyState?: string;
  aliasAssigned?: number | boolean | null;
  alias?: string[];
  errorMessage?: string;
};

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export const hostUrl = (url: string) => (url.startsWith("http") ? url : `https://${url}`);

async function api<T>(
  cfg: VercelConfig,
  method: string,
  path: string,
  body?: unknown,
  query: Record<string, string> = {},
): Promise<T> {
  const url = new URL(`${cfg.apiBase}${path}`);
  url.searchParams.set("teamId", cfg.teamId);
  for (const [key, value] of Object.entries(query)) url.searchParams.set(key, value);
  const res = await fetch(url, {
    method,
    headers: { Authorization: `Bearer ${cfg.token}`, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(60_000),
  });
  const text = await res.text();
  if (!res.ok) throw new VercelApiError(`${method} ${path} failed: HTTP ${res.status} ${text.slice(0, 600)}`, res.status, text);
  if (!text) return undefined as T;
  return JSON.parse(text) as T;
}

/** Create a production deployment for an exact GitHub commit. */
export async function createProductionDeployment(
  cfg: VercelConfig,
  sha: string,
  ref: string = DEPLOY.productionBranch,
): Promise<{ id: string; url: string }> {
  const data = await api<{ id?: string; url?: string }>(cfg, "POST", "/v13/deployments", {
    name: DEPLOY.projectName,
    target: "production",
    gitSource: { type: "github", repoId: DEPLOY.githubRepoId, ref, sha },
    meta: { githubCommitSha: sha, githubCommitRef: ref, deployedBy: "github-actions-deploy-pipeline" },
  });
  if (!data?.id || !data.url) throw new Error("Vercel did not return a deployment id and url");
  return { id: data.id, url: hostUrl(data.url) };
}

export async function getDeployment(cfg: VercelConfig, deploymentId: string): Promise<DeploymentState> {
  return api<DeploymentState>(cfg, "GET", `/v13/deployments/${encodeURIComponent(deploymentId)}`);
}

export async function getAliasDeploymentId(cfg: VercelConfig, alias: string): Promise<string | null> {
  try {
    const data = await api<{ deploymentId?: string; deployment?: { id?: string } }>(cfg, "GET", `/v4/aliases/${encodeURIComponent(alias)}`);
    return data.deploymentId ?? data.deployment?.id ?? null;
  } catch (error) {
    if (error instanceof VercelApiError && error.status === 404) return null;
    throw error;
  }
}

function eventText(event: unknown): string | null {
  if (!event || typeof event !== "object") return null;
  const e = event as { text?: unknown; payload?: { text?: unknown } };
  const text = typeof e.text === "string" ? e.text : typeof e.payload?.text === "string" ? e.payload.text : "";
  return text ? text : null;
}

/** Remove the API token and any env values that look secret before logging build output. */
export function redactSecrets(text: string, token: string, env: Record<string, string | undefined> = process.env): string {
  let out = token ? text.split(token).join("***") : text;
  for (const [name, value] of Object.entries(env)) {
    if (!value || value.length < 8 || !/(TOKEN|SECRET|KEY|PASSWORD|PASSWD|CREDENTIAL)/i.test(name)) continue;
    out = out.split(value).join("***");
  }
  return out;
}

/** Last N lines of a failed deployment's build log, redacted. Never throws. */
export async function getDeploymentBuildLogTail(cfg: VercelConfig, deploymentId: string, limit = 60): Promise<string[]> {
  try {
    const data = await api<unknown>(cfg, "GET", `/v3/deployments/${encodeURIComponent(deploymentId)}/events`, undefined, { builds: "1" });
    const events: unknown[] = Array.isArray(data)
      ? data
      : data && typeof data === "object" && Array.isArray((data as { events?: unknown }).events)
        ? (data as { events: unknown[] }).events
        : [];
    const lines = events
      .map(eventText)
      .filter((line): line is string => line !== null)
      .flatMap((line) => line.split(/\r?\n/));
    return lines.slice(-limit).map((line) => redactSecrets(line, cfg.token));
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return [`Could not fetch build events for ${deploymentId}: ${redactSecrets(detail, cfg.token)}`];
  }
}

export async function waitForDeploymentReady(
  cfg: VercelConfig,
  deploymentId: string,
  opts: { timeoutMs?: number; intervalMs?: number; log?: (message: string) => void } = {},
): Promise<DeploymentState> {
  const timeoutMs = opts.timeoutMs ?? 15 * 60_000;
  const intervalMs = opts.intervalMs ?? 10_000;
  const deadline = Date.now() + timeoutMs;
  let last = "";
  for (;;) {
    const dep = await getDeployment(cfg, deploymentId);
    const state = dep.readyState ?? "UNKNOWN";
    if (state !== last) {
      opts.log?.(`Deployment ${deploymentId} state: ${state}`);
      last = state;
    }
    if (state === "READY") return dep;
    if (state === "ERROR" || state === "CANCELED") {
      const tail = await getDeploymentBuildLogTail(cfg, deploymentId, 60);
      if (tail.length) {
        opts.log?.(`Last ${tail.length} build log line(s) for ${deploymentId}:`);
        for (const line of tail) opts.log?.(line);
      }
      throw new Error(`Production deployment ${deploymentId} ended in state ${state}${dep.errorMessage ? `: ${dep.errorMessage}` : ""}. Live production was not changed.`);
    }
    if (Date.now() > deadline) throw new Error(`Timed out waiting for deployment ${deploymentId} to become READY (last state ${state}).`);
    await sleep(intervalMs);
  }
}

export async function waitForAlias(
  cfg: VercelConfig,
  alias: string,
  deploymentId: string,
  opts: { timeoutMs?: number; intervalMs?: number; log?: (message: string) => void } = {},
): Promise<boolean> {
  const timeoutMs = opts.timeoutMs ?? 180_000;
  const intervalMs = opts.intervalMs ?? 5_000;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const current = await getAliasDeploymentId(cfg, alias);
    if (current === deploymentId) return true;
    if (Date.now() > deadline) {
      opts.log?.(`${alias} still points to ${current ?? "nothing"} after ${Math.round(timeoutMs / 1000)}s`);
      return false;
    }
    await sleep(intervalMs);
  }
}

/** Vercel instant rollback: points every production domain at an earlier deployment. */
export async function requestRollback(cfg: VercelConfig, deploymentId: string, description: string): Promise<void> {
  await api(cfg, "POST", `/v1/projects/${encodeURIComponent(cfg.projectId)}/rollback/${encodeURIComponent(deploymentId)}`, {}, { description });
}

export async function assignAlias(cfg: VercelConfig, deploymentId: string, alias: string): Promise<void> {
  await api(cfg, "POST", `/v2/deployments/${encodeURIComponent(deploymentId)}/aliases`, { alias });
}

/**
 * Restore production to a known deployment. Tries the instant rollback API first.
 * If that is rejected (for example a plan limit on how far back it can go) or the
 * live alias does not move, it assigns the production aliases directly.
 */
export async function rollbackProduction(
  cfg: VercelConfig,
  target: { deploymentId: string },
  opts: { log?: (message: string) => void; aliasTimeoutMs?: number; aliasIntervalMs?: number } = {},
): Promise<{ method: string; aliasesAssigned: string[] }> {
  const log = opts.log ?? (() => {});
  const primary = DEPLOY.productionAliases[0]!;
  const aliasWait = { timeoutMs: opts.aliasTimeoutMs ?? 60_000, intervalMs: opts.aliasIntervalMs ?? 5_000, log };
  let rollbackError = "";
  try {
    await requestRollback(
      cfg,
      target.deploymentId,
      `Automated rollback: live smoke failed. Restoring last good deployment ${target.deploymentId}.`,
    );
    log(`Rollback API accepted ${target.deploymentId}; waiting for ${primary} to route to it.`);
    if (await waitForAlias(cfg, primary, target.deploymentId, aliasWait)) {
      return { method: "Vercel rollback API", aliasesAssigned: [] };
    }
    rollbackError = `rollback API accepted the request but ${primary} did not route to ${target.deploymentId}`;
  } catch (error) {
    rollbackError = error instanceof Error ? error.message : String(error);
    log(`Rollback API did not complete (${rollbackError}); falling back to direct alias assignment.`);
  }

  const aliasesAssigned: string[] = [];
  for (const alias of DEPLOY.productionAliases) {
    try {
      await assignAlias(cfg, target.deploymentId, alias);
      aliasesAssigned.push(alias);
      log(`Assigned ${alias} -> ${target.deploymentId}`);
    } catch (error) {
      log(`Could not assign ${alias} (${error instanceof Error ? error.message : String(error)}); continuing.`);
    }
  }
  if (await waitForAlias(cfg, primary, target.deploymentId, { ...aliasWait, timeoutMs: opts.aliasTimeoutMs ?? 90_000 })) {
    return { method: "direct alias assignment", aliasesAssigned };
  }
  throw new Error(
    `Rollback to ${target.deploymentId} failed: ${rollbackError || "rollback API rejected the request"}. Alias fallback did not route ${primary} to ${target.deploymentId}.`,
  );
}
