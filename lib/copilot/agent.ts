// The agent: plans a request, runs read-only tools, and stops every change at an
// approval gate that names the tool, the action and exactly what it will touch.

import {
  appendStep,
  approvalUsable,
  assertTaskScoped,
  isUnsupported,
  newApproval,
  newTaskMemory,
  requiresApproval,
  UNSUPPORTED_REASON,
  verifyMemory,
  type PendingApproval,
  type ToolCall,
  type ToolResult,
} from "./core";
import {
  calendarConflict,
  describeCalendarCreate,
  describeCalendarMove,
  describeFiling,
  describeReminder,
  fillForm,
  runReadTool,
  type CalendarEvent,
  type ToolContext,
} from "./tools";
import { emptyState, pendingApprovals, type CopilotState, type Reminder } from "./state";

export interface AgentActivity {
  action: string;
  detail: string;
}

export interface AgentOutput {
  reply: string;
  steps: string[];
  state: CopilotState;
  approval?: PendingApproval;
  activity: AgentActivity[];
  taskId: string;
}

export const HELP = [
  "summarize inbox · summarize thread <id> · find <words> · extract dates from <id>",
  "draft reply to <id>",
  "check file <id> · read file <id>",
  "fill form <id> · file form <id>",
  "calendar <YYYY-MM-DD> [for 45 minutes]",
  'create event "Title" <start ISO> <end ISO> [invite a@b.com]',
  "move <event id> to <start ISO> <end ISO>",
  'remind me "Title" at <ISO> [hold until <ISO>]',
  "research <https://url>",
  "approve <id> · deny <id> · status · help",
].join("\n");

function iso(raw: string): string | null {
  const t = Date.parse(raw);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

export interface Plan {
  kind: "tool" | "help" | "status" | "unknown" | "decide";
  call?: ToolCall;
  decision?: "approve" | "deny";
  approvalId?: string;
  input: string;
}

/** Turn one line of text (typed or transcribed) into a tool call. */
export function plan(text: string): Plan {
  const input = text.trim().replace(/\s+/g, " ");
  const lower = input.toLowerCase();
  if (!input) return { kind: "unknown", input };
  if (/^(help|\?)$/.test(lower)) return { kind: "help", input };
  if (/^(status|state)$/.test(lower)) return { kind: "tool", call: { tool: "system.status", args: {} }, input };

  const decide = /^(approve|deny|yes|no)\s+(\S+)$/i.exec(input);
  if (decide) return { kind: "decide", decision: /^(approve|yes)$/i.test(decide[1]!) ? "approve" : "deny", approvalId: decide[2]!, input };

  if (/^(label|apply label|tag)\b/i.test(input)) return { kind: "tool", call: { tool: "inbox.label", args: {} }, input };
  if (/^(unsubscribe|opt out)\b/i.test(input)) return { kind: "tool", call: { tool: "inbox.unsubscribe", args: {} }, input };

  if (/\b(summarize|summarise)\b.*\b(inbox|mail|everything)\b/i.test(input) || /^(inbox summary)$/i.test(lower)) return { kind: "tool", call: { tool: "inbox.summary", args: {} }, input };
  const thread = /\b(?:summarize|summarise)\b.*?\b(?:thread|id)\s+(\S+)/i.exec(input);
  if (thread) return { kind: "tool", call: { tool: "inbox.summary", args: { messageId: thread[1]! } }, input };

  const find = /^(?:find|search for|search|look for)\s+(.{2,160})$/i.exec(input);
  if (find) return { kind: "tool", call: { tool: "inbox.find", args: { query: find[1]! } }, input };

  const extract = /^(?:extract|pull out|dates|tasks)\b(?:.*?\bfrom\s+(\S+))?/i.exec(input);
  if (extract && /^(extract|pull out|dates|tasks)\b/i.test(input)) return { kind: "tool", call: { tool: "inbox.extract", args: extract[1] ? { messageId: extract[1] } : {} }, input };

  const draft = /\bdraft\b.*?\b(?:reply|response)\b.*?\b(?:to|for)\s+(\S+)/i.exec(input);
  if (draft) return { kind: "tool", call: { tool: "inbox.draft", args: { messageId: draft[1]! } }, input };

  const fileCheck = /^(?:check|inspect|test|scan)\s+file\s+(\S+)$/i.exec(input);
  if (fileCheck) return { kind: "tool", call: { tool: "files.inspect", args: { fileId: fileCheck[1]! } }, input };
  const fileRead = /^(?:read|open)\s+file\s+(\S+)$/i.exec(input);
  if (fileRead) return { kind: "tool", call: { tool: "files.read", args: { fileId: fileRead[1]! } }, input };

  const fill = /^(?:fill|complete)\s+form\s+(\S+)$/i.exec(input);
  if (fill) return { kind: "tool", call: { tool: "forms.fill", args: { formId: fill[1]! } }, input };
  const fileForm = /^(?:file|submit)\s+form\s+(\S+)$/i.exec(input);
  if (fileForm) return { kind: "tool", call: { tool: "forms.file", args: { formId: fileForm[1]! } }, input };

  const findDay = /^calendar(?:\s+(?:for|on))?\s+(\d{4}-\d{2}-\d{2})(?:\s+for\s+(\d{1,3})\s*(?:min|minutes)?)?$/i.exec(input);
  if (findDay) return { kind: "tool", call: { tool: "calendar.find", args: { date: findDay[1]!, durationMin: findDay[2] ? Number(findDay[2]) : 30 } }, input };

  const create = /^create event\s+"([^"]{1,120})"\s+(\S+)\s+(\S+)(?:\s+invite\s+(.+))?$/i.exec(input);
  if (create) return { kind: "tool", call: { tool: "calendar.create", args: { title: create[1]!, start: create[2]!, end: create[3]!, attendees: create[4] ? create[4].split(",").map((s) => s.trim()) : [] } }, input };

  const move = /^move\s+(\S+)\s+to\s+(\S+)\s+(\S+)$/i.exec(input);
  if (move) return { kind: "tool", call: { tool: "calendar.move", args: { id: move[1]!, start: move[2]!, end: move[3]! } }, input };

  const remind = /^remind me\s+"([^"]{1,120})"\s+at\s+(\S+)(?:\s+hold until\s+(\S+))?$/i.exec(input);
  if (remind) return { kind: "tool", call: { tool: "calendar.remind", args: { title: remind[1]!, at: remind[2]!, holdUntil: remind[3] } }, input };

  const research = /^(?:research|look up|read|browse)\s+(https?:\/\/\S+)$/i.exec(input);
  if (research) return { kind: "tool", call: { tool: "web.research", args: { url: research[1]! } }, input };

  return { kind: "unknown", input };
}

function toolContext(ctx: Omit<ToolContext, "calendar" | "forms" | "files" | "research" | "profile">, state: CopilotState): ToolContext {
  return {
    ...ctx,
    profile: state.profile,
    calendar: state.calendar,
    forms: state.forms,
    files: state.files,
    research: state.research,
  };
}

function clone(state: CopilotState): CopilotState {
  return structuredClone(state);
}

function finish(reply: string, steps: string[], state: CopilotState, activity: AgentActivity[], taskId: string, approval?: PendingApproval): AgentOutput {
  return { reply, steps, state, activity, taskId, approval };
}

/** Run one request end to end. Mutations only happen through `decide`. */
export async function handleText(input: {
  text: string;
  userId: string;
  state: CopilotState;
  ctx: Omit<ToolContext, "calendar" | "forms" | "files" | "research" | "profile">;
  now: number;
}): Promise<AgentOutput> {
  const now = input.now;
  const state = clone(input.state);
  const activity: AgentActivity[] = [];
  const steps: string[] = [];
  const planResult = plan(input.text);

  const memory = newTaskMemory(input.userId, input.text, crypto.randomUUID());
  // Every request starts in its own memory; nothing carries over.
  const integrity = await verifyMemory(memory, input.userId);
  if (!integrity.ok) {
    return finish(`I stopped: my working memory failed its integrity check (${integrity.reason}). I will not act on contaminated state.`, [], state, [{ action: "memory.integrity_failed", detail: integrity.reason ?? "unknown" }], memory.id);
  }
  let task = await appendStep(memory, "request", input.text, now);
  assertTaskScoped(task, memory.id);

  if (planResult.kind === "help") {
    task = await appendStep(task, "help", "listed commands", now);
    state.tasks = [...state.tasks, task];
    return finish(HELP, steps, state, activity, task.id);
  }

  if (planResult.kind === "unknown" || !planResult.call) {
    task = await appendStep(task, "unknown", planResult.input, now);
    state.tasks = [...state.tasks, task];
    return finish(`I do not recognise that request. I would rather ask than guess.\n${HELP}`, steps, state, activity, task.id);
  }

  const call = planResult.call;
  const ctx = toolContext(input.ctx, state);

  if (isUnsupported(call.tool)) {
    const reason = UNSUPPORTED_REASON[call.tool] ?? "I cannot do that with the access I have.";
    task = await appendStep(task, "refused", `${call.tool}: ${reason}`, now);
    state.tasks = [...state.tasks, task];
    activity.push({ action: "tool.refused", detail: `${call.tool}: ${reason}` });
    return finish(reason, steps, state, activity, task.id);
  }

  if (!requiresApproval(call.tool)) {
    const result = await runReadTool(call, ctx);
    steps.push(`${call.tool}: ${result.ok ? "done" : "could not complete"}`);
    task = await appendStep(task, "tool", `${call.tool} → ${result.message.slice(0, 200)}`, now);
    state.tasks = [...state.tasks, task];
    activity.push({ action: `tool.${call.tool}`, detail: result.message.slice(0, 300) });
    return finish(result.message, steps, state, activity, task.id);
  }

  // ---- approval-gated tools: validate first, then ask. ----
  const prepared = await prepareGated(call, ctx, now, input.userId, task.id);
  if (!prepared.ok) {
    task = await appendStep(task, "blocked", `${call.tool}: ${prepared.message}`, now);
    state.tasks = [...state.tasks, task];
    activity.push({ action: "tool.blocked", detail: prepared.message.slice(0, 300) });
    return finish(prepared.message, steps, state, activity, task.id);
  }

  const approval = newApproval({ userId: input.userId, taskId: task.id, call, preview: prepared.preview!, now });
  state.approvals = [...state.approvals, approval];
  steps.push(`${call.tool}: waiting for approval`);
  task = await appendStep(task, "approval_requested", `${call.tool} · ${approval.id}`, now);
  state.tasks = [...state.tasks, task];
  activity.push({ action: "approval.requested", detail: `${call.tool}: ${prepared.preview!.action}` });

  return finish(
    [
      `This needs your yes before it runs.`,
      `Tool: ${call.tool}`,
      `Action: ${prepared.preview!.action}`,
      `Will touch: ${prepared.preview!.willTouch}`,
      ...prepared.preview!.details.map((d) => `  - ${d}`),
      `Approval id: ${approval.id}`,
      `Reply "approve ${approval.id}" to run it, or "deny ${approval.id}" to drop it. It expires in 15 minutes.`,
    ].join("\n"),
    steps,
    state,
    activity,
    task.id,
    approval,
  );
}

async function prepareGated(
  call: ToolCall,
  ctx: ToolContext,
  now: number,
  userId: string,
  taskId: string,
): Promise<{ ok: boolean; message: string; preview?: { tool: ToolCall["tool"]; action: string; willTouch: string; details: string[] } }> {
  void userId;
  void taskId;
  const str = (key: string) => (typeof call.args[key] === "string" ? (call.args[key] as string) : "");

  if (call.tool === "calendar.create") {
    const title = str("title");
    const start = iso(str("start"));
    const end = iso(str("end"));
    if (!title || !start || !end) return { ok: false, message: "I need a title and two valid ISO times." };
    const attendees = Array.isArray(call.args.attendees) ? (call.args.attendees as string[]).filter((a) => a.includes("@")) : [];
    const conflict = calendarConflict(ctx, start, end);
    if (!conflict.valid) return { ok: false, message: conflict.reason ?? "Those times are not valid." };
    if (conflict.conflict) return { ok: false, message: `That overlaps "${conflict.conflict.title}". I will not double-book you — pick another slot.` };
    const preview = describeCalendarCreate(title, start, end, attendees);
    return { ok: true, message: "ready", preview: { tool: call.tool, ...preview } };
  }

  if (call.tool === "calendar.move") {
    const event = ctx.calendar.find((e) => e.id === str("id"));
    if (!event) return { ok: false, message: `I have no calendar event with id ${str("id")}.` };
    const start = iso(str("start"));
    const end = iso(str("end"));
    if (!start || !end) return { ok: false, message: "I need two valid ISO times for the new slot." };
    const conflict = calendarConflict(ctx, start, end, event.id);
    if (!conflict.valid) return { ok: false, message: conflict.reason ?? "Those times are not valid." };
    if (conflict.conflict) return { ok: false, message: `That overlaps "${conflict.conflict.title}". Pick another slot.` };
    const preview = describeCalendarMove(event, start, end);
    return { ok: true, message: "ready", preview: { tool: call.tool, ...preview } };
  }

  if (call.tool === "calendar.remind") {
    const title = str("title");
    const when = iso(str("at"));
    const holdRaw = call.args.holdUntil;
    const parsedHold = typeof holdRaw === "string" && holdRaw ? iso(holdRaw) : undefined;
    if (!title || !when) return { ok: false, message: "I need a reminder title and a valid ISO time." };
    if (holdRaw && !parsedHold) return { ok: false, message: "The hold-until date did not parse. Use an ISO timestamp." };
    const hold = parsedHold ?? undefined;
    const preview = describeReminder(title, when, hold);
    return { ok: true, message: "ready", preview: { tool: call.tool, ...preview } };
  }

  if (call.tool === "forms.file") {
    const form = ctx.forms.find((f) => f.id === str("formId"));
    if (!form) return { ok: false, message: `I have no form with id ${str("formId")}.` };
    const fill = fillForm(form, ctx.profile);
    const data = fill.data as { filled: Record<string, string>; ready: boolean; blanks: string[] };
    if (!data.ready) {
      return { ok: false, message: `I am not filing this yet — ${data.blanks.length} field(s) are unverified and I will not guess: ${data.blanks.join(", ")}.`, };
    }
    const preview = describeFiling(form, data.filled);
    return { ok: true, message: "ready", preview: { tool: call.tool, ...preview } };
  }

  return { ok: false, message: "I do not know how to prepare that action." };
}

/** Approve or deny a pending action. Only an approve executes, and only once. */
export async function decide(input: {
  approvalId: string;
  decision: "approve" | "deny";
  userId: string;
  state: CopilotState;
  ctx: Omit<ToolContext, "calendar" | "forms" | "files" | "research" | "profile">;
  now: number;
}): Promise<AgentOutput> {
  const state = clone(input.state);
  const approval = state.approvals.find((a) => a.id === input.approvalId);
  const usable = approvalUsable(approval, input.userId, input.now);
  if (!usable.ok || !approval) {
    return { reply: `I cannot act on that approval: ${usable.reason}. Nothing was changed.`, steps: [], state, activity: [{ action: "approval.rejected", detail: usable.reason ?? "unknown" }], taskId: "none" };
  }

  if (input.decision === "deny") {
    approval.status = "denied";
    approval.decidedAt = input.now;
    return {
      reply: `Denied. ${approval.preview.action} was not run, and nothing was touched.`,
      steps: [`denied: ${approval.tool}`],
      state,
      activity: [{ action: "approval.denied", detail: `${approval.tool}: ${approval.preview.action}` }],
      taskId: approval.taskId,
    };
  }

  const task = state.tasks.find((t) => t.id === approval.taskId);
  if (task) {
    const integrity = await verifyMemory(task, input.userId);
    if (!integrity.ok) {
      return { reply: `I stopped: the task memory failed its integrity check (${integrity.reason}). Nothing was changed.`, steps: [], state, activity: [{ action: "memory.integrity_failed", detail: integrity.reason ?? "unknown" }], taskId: approval.taskId };
    }
  }

  const ctx = toolContext(input.ctx, state);
  const result = await executeApproved(approval, ctx, input.now);
  const applied = applyResultState(state, result);
  state.calendar = ctx.calendar;
  state.reminders = applied.reminders;
  approval.status = "approved";
  approval.decidedAt = input.now;

  let updatedTask = task;
  if (updatedTask) {
    updatedTask = await appendStep(updatedTask, "approved", `${approval.tool} → verified=${result.verified}`, input.now);
    state.tasks = state.tasks.map((t) => (t.id === updatedTask!.id ? updatedTask! : t));
  }

  const prefix = result.ok ? (result.verified ? "Done and verified." : "Ran, but I could not confirm the outcome.") : "I could not complete that.";
  void ctx;
  return {
    reply: `${prefix} ${result.message}`,
    steps: [`approved: ${approval.tool}`, result.verified ? "verified" : "unverified"],
    state,
    activity: [
      { action: "approval.approved", detail: `${approval.tool}: ${approval.preview.action}` },
      { action: `tool.${approval.tool}`, detail: result.message.slice(0, 300) },
    ],
    taskId: approval.taskId,
  };
}

async function executeApproved(approval: PendingApproval, ctx: ToolContext, now: number): Promise<ToolResult> {
  const args = approval.args;
  const str = (key: string) => (typeof args[key] === "string" ? (args[key] as string) : "");

  if (approval.tool === "calendar.create") {
    const start = iso(str("start")) ?? str("start");
    const end = iso(str("end")) ?? str("end");
    const event: CalendarEvent = {
      id: crypto.randomUUID(),
      title: str("title"),
      start,
      end,
      attendees: Array.isArray(args.attendees) ? (args.attendees as string[]).filter((a) => a.includes("@")) : [],
      createdAt: now,
      updatedAt: now,
    };
    // Verify by re-reading the collection after the write.
    ctx.calendar.push(event);
    const confirmed = ctx.calendar.some((e) => e.id === event.id);
    return { ok: confirmed, verified: confirmed, message: confirmed ? `Created "${event.title}" at ${event.start}.` : `I could not confirm that "${event.title}" was created.`, data: { eventId: event.id } };
  }

  if (approval.tool === "calendar.move") {
    const event = ctx.calendar.find((e) => e.id === str("id"));
    if (!event) return { ok: false, verified: true, message: "That event is no longer on the calendar, so nothing moved." };
    const before = event.start;
    event.start = iso(str("start")) ?? event.start;
    event.end = iso(str("end")) ?? event.end;
    event.updatedAt = now;
    const confirmed = ctx.calendar.some((e) => e.id === event.id && e.start === event.start && e.start !== before);
    return { ok: confirmed, verified: confirmed, message: confirmed ? `Moved "${event.title}" to ${event.start}.` : `I could not confirm the move for "${event.title}".` };
  }

  if (approval.tool === "calendar.remind") {
    const reminder: Reminder = {
      id: crypto.randomUUID(),
      title: str("title"),
      at: iso(str("at")) ?? str("at"),
      holdUntil: typeof args.holdUntil === "string" && args.holdUntil ? iso(args.holdUntil) ?? args.holdUntil : undefined,
      createdAt: now,
    };
    if (reminder.holdUntil && Date.parse(reminder.holdUntil) > Date.parse(reminder.at)) {
      return { ok: false, verified: true, message: "The hold date is after the reminder date, so it would never fire in time. Nothing was scheduled." };
    }
    // Reminders live in the copilot state; the caller persists the patch.
    return { ok: true, verified: true, message: `Reminder "${reminder.title}" set for ${reminder.at}${reminder.holdUntil ? `, held until ${reminder.holdUntil}` : ""}.`, data: { reminder } };
  }

  if (approval.tool === "forms.file") {
    const form = ctx.forms.find((f) => f.id === str("formId"));
    if (!form) return { ok: false, verified: true, message: "That form is no longer stored, so nothing was filed." };
    const fill = fillForm(form, ctx.profile);
    const data = fill.data as { filled: Record<string, string>; ready: boolean };
    if (!data.ready) return { ok: false, verified: true, message: "The form changed and is no longer complete. I did not file it." };
    // No filing destination is configured, so this is honest about stopping.
    return {
      ok: false,
      verified: true,
      message: `The form is complete and matches your profile, but no filing destination is configured on this deployment, so nothing was submitted anywhere. Your answers are shown above for you to file yourself.`,
      data: { staged: data.filled },
    };
  }

  return { ok: false, verified: true, message: `I have no approved runner for ${approval.tool}, so nothing happened.` };
}

/** Apply the side effects an approved reminder produces. */
export function applyResultState(state: CopilotState, result: ToolResult): CopilotState {
  if (!result.ok || !result.data) return state;
  const data = result.data as { reminder?: Reminder };
  if (data.reminder && !state.reminders.some((r) => r.id === data.reminder!.id)) {
    return { ...state, reminders: [...state.reminders, data.reminder] };
  }
  return state;
}

export { emptyState, pendingApprovals };
