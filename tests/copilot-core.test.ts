import { describe, expect, it } from "vitest";
import {
  appendStep,
  approvalUsable,
  isUnsupported,
  newApproval,
  newTaskMemory,
  requiresApproval,
  UNSUPPORTED_REASON,
  verifyMemory,
} from "@/lib/copilot/core";
import { decide, handleText, plan } from "@/lib/copilot/agent";
import { emptyState } from "@/lib/copilot/state";

const NOW = 1_800_000_000_000;
const userId = "user-1";
const baseCtx = { userId, messages: [], now: NOW };

function preview(tool: "calendar.create") {
  return { tool, action: "Create \"Standup\"", willTouch: "your calendar", details: ["start: 2026-11-05T09:00:00.000Z"] };
}

describe("isolated task memory", () => {
  it("chains steps and verifies the chain", async () => {
    let memory = newTaskMemory(userId, "summarize inbox", "task-1");
    memory = await appendStep(memory, "request", "summarize inbox", NOW);
    memory = await appendStep(memory, "tool", "inbox.summary", NOW + 1);
    expect(await verifyMemory(memory, userId)).toEqual({ ok: true });
    expect(memory.steps).toHaveLength(2);
    expect(memory.steps[1]!.prev).toBe(memory.steps[0]!.hash);
  });

  it("detects an edited step", async () => {
    let memory = newTaskMemory(userId, "task", "task-2");
    memory = await appendStep(memory, "request", "original", NOW);
    memory.steps[0]!.detail = "tampered";
    const check = await verifyMemory(memory, userId);
    expect(check.ok).toBe(false);
    expect(check.reason).toMatch(/hash mismatch/);
  });

  it("refuses memory from another account", async () => {
    const memory = newTaskMemory("someone-else", "task", "task-3");
    expect((await verifyMemory(memory, userId)).reason).toMatch(/another account/);
  });
});

describe("approval policy", () => {
  it("gates changes and submissions but not reads", () => {
    expect(requiresApproval("inbox.summary")).toBe(false);
    expect(requiresApproval("web.research")).toBe(false);
    expect(requiresApproval("calendar.create")).toBe(true);
    expect(requiresApproval("calendar.move")).toBe(true);
    expect(requiresApproval("calendar.remind")).toBe(true);
    expect(requiresApproval("forms.file")).toBe(true);
    expect(isUnsupported("inbox.label")).toBe(true);
    expect(UNSUPPORTED_REASON["inbox.unsubscribe"]).toMatch(/read-only/);
  });

  it("rejects expired, foreign and already-decided approvals", () => {
    const approval = newApproval({ userId, taskId: "t", call: { tool: "calendar.create", args: {} }, preview: preview("calendar.create"), now: NOW, id: "ap-1" });
    expect(approvalUsable(approval, userId, NOW + 1000)).toEqual({ ok: true });
    expect(approvalUsable(approval, "other", NOW).reason).toMatch(/another account/);
    expect(approvalUsable(approval, userId, NOW + 20 * 60_000).reason).toMatch(/expired/);
    expect(approvalUsable({ ...approval, status: "denied" }, userId, NOW).reason).toMatch(/denied/);
    expect(approvalUsable(undefined, userId, NOW).reason).toMatch(/no such approval/);
  });
});

describe("planning", () => {
  it("plans read-only, gated and unsupported requests", () => {
    expect(plan("summarize inbox")).toMatchObject({ kind: "tool", call: { tool: "inbox.summary" } });
    expect(plan("find invoice")).toMatchObject({ kind: "tool", call: { tool: "inbox.find", args: { query: "invoice" } } });
    expect(plan("check file abc")).toMatchObject({ kind: "tool", call: { tool: "files.inspect", args: { fileId: "abc" } } });
    expect(plan('create event "Standup" 2026-11-05T09:00:00Z 2026-11-05T09:30:00Z')).toMatchObject({ kind: "tool", call: { tool: "calendar.create" } });
    expect(plan("unsubscribe")).toMatchObject({ kind: "tool", call: { tool: "inbox.unsubscribe" } });
    expect(plan("approve ap-1")).toMatchObject({ kind: "decide", decision: "approve", approvalId: "ap-1" });
    expect(plan("make me a sandwich")).toMatchObject({ kind: "unknown" });
    expect(plan("help")).toMatchObject({ kind: "help" });
  });
});

describe("agent gates", () => {
  it("returns an approval instead of creating an event", async () => {
    const out = await handleText({ text: 'create event "Standup" 2026-11-05T09:00:00Z 2026-11-05T09:30:00Z', userId, state: emptyState(), ctx: baseCtx, now: NOW });
    expect(out.approval).toBeDefined();
    expect(out.approval!.tool).toBe("calendar.create");
    expect(out.state.calendar).toHaveLength(0);
    expect(out.reply).toContain("needs your yes");
    expect(out.reply).toContain(out.approval!.id);
    expect(out.activity.some((a) => a.action === "approval.requested")).toBe(true);
  });

  it("runs the action only after approval, and verifies it", async () => {
    const first = await handleText({ text: 'create event "Standup" 2026-11-05T09:00:00Z 2026-11-05T09:30:00Z', userId, state: emptyState(), ctx: baseCtx, now: NOW });
    const approved = await decide({ approvalId: first.approval!.id, decision: "approve", userId, state: first.state, ctx: baseCtx, now: NOW + 1000 });
    expect(approved.state.calendar).toHaveLength(1);
    expect(approved.state.calendar[0]!.title).toBe("Standup");
    expect(approved.reply.startsWith("Done and verified.")).toBe(true);
    expect(approved.state.approvals[0]!.status).toBe("approved");
  });

  it("does nothing when denied", async () => {
    const first = await handleText({ text: 'create event "Standup" 2026-11-05T09:00:00Z 2026-11-05T09:30:00Z', userId, state: emptyState(), ctx: baseCtx, now: NOW });
    const denied = await decide({ approvalId: first.approval!.id, decision: "deny", userId, state: first.state, ctx: baseCtx, now: NOW + 1000 });
    expect(denied.state.calendar).toHaveLength(0);
    expect(denied.state.approvals[0]!.status).toBe("denied");
    expect(denied.reply).toContain("was not run");
  });

  it("refuses to double-book before asking for approval", async () => {
    const state = emptyState();
    state.calendar.push({ id: "ev-1", title: "Existing", start: "2026-11-05T09:00:00.000Z", end: "2026-11-05T10:00:00.000Z", attendees: [], createdAt: NOW, updatedAt: NOW });
    const out = await handleText({ text: 'create event "Overlap" 2026-11-05T09:30:00Z 2026-11-05T10:30:00Z', userId, state, ctx: baseCtx, now: NOW });
    expect(out.approval).toBeUndefined();
    expect(out.reply).toMatch(/overlaps/);
  });

  it("is plain about what it cannot do", async () => {
    const out = await handleText({ text: "unsubscribe from the newsletter", userId, state: emptyState(), ctx: baseCtx, now: NOW });
    expect(out.approval).toBeUndefined();
    expect(out.reply).toMatch(/read-only/);
  });

  it("asks instead of guessing at an unknown request", async () => {
    const out = await handleText({ text: "make me a sandwich", userId, state: emptyState(), ctx: baseCtx, now: NOW });
    expect(out.reply).toMatch(/rather ask than guess/);
    expect(out.reply).toContain("approve <id>");
  });

  it("runs read-only research without a gate, with its source", async () => {
    const fetcher = (async () =>
      new Response("<title>Example</title><p>This is a long enough sentence to summarise for the user in the report.</p>", { status: 200 })) as unknown as typeof fetch;
    const out = await handleText({ text: "research https://example.com/a", userId, state: emptyState(), ctx: { ...baseCtx, fetcher }, now: NOW });
    expect(out.approval).toBeUndefined();
    expect(out.reply).toContain("Source: https://example.com/a");
    expect(out.reply).toContain("nothing was submitted");
  });

  it("will not file a form that is incomplete", async () => {
    const state = emptyState();
    state.profile = { fullName: "Ada Lovelace" };
    state.forms.push({ id: "form-1", name: "Vendor form", fields: [{ id: "name", label: "Full name", type: "text", required: true }, { id: "ssn", label: "SSN", type: "text", required: true }], createdAt: NOW });
    const out = await handleText({ text: "file form form-1", userId, state, ctx: baseCtx, now: NOW });
    expect(out.approval).toBeUndefined();
    expect(out.reply).toMatch(/will not guess/);
  });

  it("files a complete form only through the gate, and says it was not submitted", async () => {
    const state = emptyState();
    state.profile = { fullName: "Ada Lovelace", email: "ada@example.com" };
    state.forms.push({ id: "form-2", name: "Vendor form", fields: [{ id: "name", label: "Full name", type: "text", required: true }, { id: "email", label: "Email", type: "email", required: true }], createdAt: NOW });
    const first = await handleText({ text: "file form form-2", userId, state, ctx: baseCtx, now: NOW });
    expect(first.approval).toBeDefined();
    const result = await decide({ approvalId: first.approval!.id, decision: "approve", userId, state: first.state, ctx: baseCtx, now: NOW + 1000 });
    expect(result.reply).toContain("no filing destination is configured");
    expect(result.reply).toContain("nothing was submitted");
  });

  it("stops when task memory fails its integrity check", async () => {
    const first = await handleText({ text: 'create event "Standup" 2026-11-05T09:00:00Z 2026-11-05T09:30:00Z', userId, state: emptyState(), ctx: baseCtx, now: NOW });
    const state = first.state;
    state.tasks[0]!.steps[0]!.detail = "tampered";
    const result = await decide({ approvalId: first.approval!.id, decision: "approve", userId, state, ctx: baseCtx, now: NOW + 1000 });
    expect(result.state.calendar).toHaveLength(0);
    expect(result.reply).toMatch(/integrity check/);
  });
});
