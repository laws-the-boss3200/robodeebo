import type { NextRequest } from "next/server";
import { z } from "zod";
import { parseState, serializeState } from "@/lib/copilot/state";
import type { FileDoc } from "@/lib/copilot/tools";
import { guardBody, json, readJson } from "@/lib/http";
import { scanAttachment } from "@/lib/security/attachments";
import { getEnv } from "@/lib/env";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({
  name: z.string().trim().min(1).max(200),
  size: z.number().nonnegative().max(100 * 1024 * 1024),
  mime: z.string().max(120).optional(),
  text: z.string().max(64_000).optional(),
});

/** Scan an attachment without running it. Flagged files are quarantined. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to scan an attachment." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/attachment", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Invalid request." }, 400);

  const now = Date.now();
  const scan = await scanAttachment({
    name: input.data.name,
    size: input.data.size,
    mime: input.data.mime,
    text: input.data.text,
    vtKey: getEnv().VIRUSTOTAL_API_KEY,
    now,
  });

  const store = getStore();
  const userId = session.account.id;
  const state = parseState(await store.getCopilotState(userId));
  const doc: FileDoc = {
    id: crypto.randomUUID(),
    name: scan.name,
    size: scan.size,
    mime: input.data.mime ?? "application/octet-stream",
    text: input.data.text?.slice(0, 4000),
    createdAt: now,
    danger: scan.verdict === "flagged" ? "dangerous" : "clean",
    reasons: scan.checks.filter((c) => c.state === "fail").map((c) => c.detail),
    hash: scan.hash,
  };
  state.files = [...state.files, doc].slice(-100);
  await store.setCopilotState(userId, serializeState(state), now);
  await store.logActivity({
    id: crypto.randomUUID(),
    userId,
    at: now,
    actor: "user",
    action: "security.attachment_scan",
    detail: `${scan.name} · ${scan.verdict}${scan.quarantined ? " · quarantined" : ""}`,
  });

  return json({ ok: true, scan });
}
