import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { decide, handleText } from "@/lib/copilot/agent";
import { parseState, pendingApprovals, serializeState, type CopilotState } from "@/lib/copilot/state";
import { inspectFile } from "@/lib/copilot/tools";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({
  op: z.enum(["command", "decide", "profile", "upload", "form"]),
  text: z.string().trim().max(500).optional(),
  approvalId: z.string().max(100).optional(),
  decision: z.enum(["approve", "deny"]).optional(),
  profile: z.record(z.string(), z.string().max(200)).optional(),
  file: z.object({ name: z.string().max(200), size: z.number().nonnegative(), mime: z.string().max(100).optional(), text: z.string().max(64_000).optional() }).optional(),
  form: z
    .object({
      name: z.string().min(1).max(120),
      fields: z.array(z.object({ id: z.string().max(60), label: z.string().max(120), type: z.enum(["text", "email", "date", "number", "signature", "legal", "choice"]), required: z.boolean(), options: z.array(z.string().max(80)).max(20).optional() })).max(60),
    })
    .optional(),
});

async function loadState(userId: string): Promise<CopilotState> {
  return parseState(await getStore().getCopilotState(userId));
}

function summary(state: CopilotState, now: number) {
  return {
    profile: state.profile,
    calendar: state.calendar.slice(-50),
    reminders: state.reminders.slice(-50),
    forms: state.forms.map((f) => ({ id: f.id, name: f.name, fields: f.fields.length })),
    files: state.files.map((f) => ({ id: f.id, name: f.name, danger: f.danger, reasons: f.reasons, size: f.size })),
    research: state.research.slice(-10),
    approvals: pendingApprovals(state, now).map((a) => ({ id: a.id, tool: a.tool, preview: a.preview, createdAt: a.createdAt, expiresAt: a.expiresAt })),
    tasks: state.tasks.length,
  };
}

export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to use the copilot." }, 401);
  const state = await loadState(session.account.id);
  return json({ ok: true, ...summary(state, Date.now()) });
}

export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to use the copilot." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/copilot", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "Invalid copilot request." }, 400);

  const store = getStore();
  const userId = session.account.id;
  const now = Date.now();
  const state = await loadState(userId);
  const messages = await store.messagesForUser(userId);
  const base = { userId, messages, now };

  const logAll = async (rows: { action: string; detail: string }[]) => {
    for (const row of rows) {
      await store.logActivity({ id: crypto.randomUUID(), userId, at: now, actor: "deebo", action: row.action, detail: row.detail.slice(0, 500) });
    }
  };

  if (input.data.op === "command") {
    if (!input.data.text) return json({ ok: false, error: "Say or type a request." }, 400);
    const out = await handleText({ text: input.data.text, userId, state, ctx: base, now });
    await store.setCopilotState(userId, serializeState(out.state), now);
    await logAll(out.activity);
    return json({ ok: true, reply: out.reply, steps: out.steps, taskId: out.taskId, ...summary(out.state, now) });
  }

  if (input.data.op === "decide") {
    if (!input.data.approvalId || !input.data.decision) return json({ ok: false, error: "An approval id and decision are required." }, 400);
    const out = await decide({ approvalId: input.data.approvalId, decision: input.data.decision, userId, state, ctx: base, now });
    await store.setCopilotState(userId, serializeState(out.state), now);
    await logAll(out.activity);
    return json({ ok: true, reply: out.reply, steps: out.steps, ...summary(out.state, now) });
  }

  if (input.data.op === "profile") {
    const allowed = ["fullName", "email", "phone", "address", "company", "title", "tone"] as const;
    const profile = { ...state.profile };
    for (const key of allowed) {
      const value = input.data.profile?.[key];
      if (typeof value === "string" && value.trim()) profile[key] = value.trim().slice(0, 200);
    }
    profile.updatedAt = now;
    const next = { ...state, profile };
    await store.setCopilotState(userId, serializeState(next), now);
    await store.logActivity({ id: crypto.randomUUID(), userId, at: now, actor: "user", action: "copilot.profile_updated", detail: `Profile fields set: ${Object.keys(profile).filter((k) => k !== "updatedAt").join(", ")}` });
    return json({ ok: true, reply: "Profile saved. I will only use the values you give me.", ...summary(next, now) });
  }

  if (input.data.op === "upload") {
    if (!input.data.file) return json({ ok: false, error: "No file provided." }, 400);
    const file = input.data.file;
    const inspection = inspectFile(file);
    const doc = {
      id: crypto.randomUUID(),
      name: file.name,
      size: file.size,
      mime: file.mime ?? "application/octet-stream",
      text: file.text?.slice(0, 4000),
      createdAt: now,
      danger: inspection.danger,
      reasons: inspection.reasons,
    };
    const next = { ...state, files: [...state.files, doc].slice(-100) };
    await store.setCopilotState(userId, serializeState(next), now);
    await store.logActivity({ id: crypto.randomUUID(), userId, at: now, actor: "user", action: "copilot.file_uploaded", detail: `${file.name} · ${inspection.danger}` });
    return json({
      ok: true,
      file: { id: doc.id, name: doc.name, danger: doc.danger, reasons: doc.reasons },
      reply: inspection.danger === "clean" ? `${file.name} passed the danger check.` : `${file.name} is ${inspection.danger}: ${inspection.reasons.join("; ")}. I did not open it.`,
      ...summary(next, now),
    });
  }

  // form definition
  if (!input.data.form) return json({ ok: false, error: "A form name and fields are required." }, 400);
  const form = { id: crypto.randomUUID(), name: input.data.form.name, fields: input.data.form.fields, createdAt: now };
  const next = { ...state, forms: [...state.forms, form].slice(-100) };
  await store.setCopilotState(userId, serializeState(next), now);
  await store.logActivity({ id: crypto.randomUUID(), userId, at: now, actor: "user", action: "copilot.form_added", detail: `${form.name} · ${form.fields.length} field(s)` });
  return json({ ok: true, form: { id: form.id, name: form.name }, reply: `Added "${form.name}" with ${form.fields.length} field(s).`, ...summary(next, now) });
}
