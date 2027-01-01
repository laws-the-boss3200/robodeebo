import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { recordSecurityEvent } from "@/lib/security/events";
import { SHA256_RE } from "@/lib/security/file-scan";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { lookupFileHash } from "@/lib/security/virustotal";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const schema = z.object({ sha256: z.string().trim().regex(SHA256_RE, "Send the SHA-256 hash of the file.") });

// File hash lookups: 20 a minute per account (VirusTotal free keys are 4/min, so stay polite).
const FILE_LIMIT = { capacity: 20, refillPerSec: 20 / 60 };

/** Look up a file hash in VirusTotal. The file itself never leaves the browser. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to check a file hash." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/file-hash", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Send a SHA-256 file hash." }, 400);

  const decision = limit(`file-hash:${session.account.id}`, FILE_LIMIT);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  const apiKey = (process.env.VIRUSTOTAL_API_KEY ?? "").trim();
  const now = Date.now();
  const result = await lookupFileHash(input.data.sha256, { vtKey: apiKey, now });

  const store = getStore();
  const userId = session.account.id;
  const detail = `SHA-256 ${input.data.sha256.slice(0, 12)}… · ${result.status.replace("_", " ")}`;
  if (result.status === "malicious") {
    await recordSecurityEvent(store, { userId, at: now, kind: "file.scan", severity: "danger", title: "File hash flagged as malicious", detail: result.detail });
  } else if (result.status === "clean") {
    await recordSecurityEvent(store, { userId, at: now, kind: "file.scan", severity: "good", title: "File hash came back clean", detail: result.detail });
  } else if (result.status === "unseen") {
    await recordSecurityEvent(store, { userId, at: now, kind: "file.scan", severity: "info", title: "File hash not seen before", detail: result.detail });
  } else {
    await recordSecurityEvent(store, { userId, at: now, kind: "file.scan", severity: "info", title: "File hash was not checked", detail });
  }

  return json({ ok: true, configured: Boolean(apiKey), result: { ...result, hash: input.data.sha256 } });
}
