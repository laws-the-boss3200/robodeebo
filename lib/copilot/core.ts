// Copilot core: isolated task memory with a hash chain, approval records, and
// the honesty helpers every tool reports through. Pure TypeScript (Web Crypto),
// so the same code runs in routes, Convex-compatible code paths and tests.

export type ToolName =
  | "inbox.summary"
  | "inbox.find"
  | "inbox.extract"
  | "inbox.draft"
  | "inbox.label"
  | "inbox.unsubscribe"
  | "files.inspect"
  | "files.read"
  | "forms.fill"
  | "forms.file"
  | "calendar.find"
  | "calendar.create"
  | "calendar.move"
  | "calendar.remind"
  | "web.research"
  | "system.status";

export type ToolCategory = "read" | "change" | "submit" | "unsupported";

export interface ToolCall {
  tool: ToolName;
  args: Record<string, unknown>;
}

export interface ToolResult {
  ok: boolean;
  /** True only when the tool confirmed the outcome itself. Never inferred. */
  verified: boolean;
  message: string;
  data?: unknown;
  /** What the copilot still needs from the user. */
  needs?: string[];
}

export interface ApprovalPreview {
  tool: ToolName;
  action: string;
  willTouch: string;
  details: string[];
}

export interface PendingApproval {
  id: string;
  userId: string;
  taskId: string;
  tool: ToolName;
  args: Record<string, unknown>;
  preview: ApprovalPreview;
  createdAt: number;
  expiresAt: number;
  status: "pending" | "approved" | "denied";
  decidedAt?: number;
}

export const APPROVAL_TTL_MS = 15 * 60_000;

const GENESIS = "genesis";

export interface TaskStep {
  at: number;
  kind: string;
  detail: string;
  prev: string;
  hash: string;
}

export interface TaskMemory {
  id: string;
  userId: string;
  goal: string;
  steps: TaskStep[];
  /** Hash of the last step; the whole chain must recompute to match. */
  checksum: string;
  closedAt?: number;
}

function hex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function digest(parts: string[]): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(parts.join("\u0000"))));
}

/** A new task gets its own memory. Nothing is shared between tasks. */
export function newTaskMemory(userId: string, goal: string, id: string = crypto.randomUUID()): TaskMemory {
  return { id, userId, goal: goal.slice(0, 200), steps: [], checksum: GENESIS };
}

/** Append one step, chaining it to the previous hash. */
export async function appendStep(memory: TaskMemory, kind: string, detail: string, at: number): Promise<TaskMemory> {
  const prev = memory.checksum;
  const hash = await digest([prev, kind, detail, String(at), memory.id]);
  const step: TaskStep = { at, kind, detail: detail.slice(0, 500), prev, hash };
  return { ...memory, steps: [...memory.steps, step], checksum: hash };
}

/** Recompute the chain. Any edit, reorder or cross-task step breaks this. */
export async function verifyMemory(memory: TaskMemory, expectedUserId?: string): Promise<{ ok: boolean; reason?: string }> {
  if (expectedUserId && memory.userId !== expectedUserId) return { ok: false, reason: "memory belongs to another account" };
  if (memory.steps.length > 500) return { ok: false, reason: "memory exceeds its step budget" };
  let prev = GENESIS;
  for (const step of memory.steps) {
    if (step.prev !== prev) return { ok: false, reason: "chain link mismatch" };
    if (step.at <= 0) return { ok: false, reason: "step has no timestamp" };
    const hash = await digest([prev, step.kind, step.detail, String(step.at), memory.id]);
    if (hash !== step.hash) return { ok: false, reason: "step hash mismatch" };
    prev = hash;
  }
  if (prev !== memory.checksum) return { ok: false, reason: "checksum mismatch" };
  return { ok: true };
}

/** Contamination guard: a task may only read its own memory. */
export function assertTaskScoped(memory: TaskMemory, taskId: string): void {
  if (memory.id !== taskId) throw new Error("task memory is isolated per task");
}

/** Tools that change, send, file, delete or submit anything always stop at a gate. */
export const TOOL_POLICY: Record<ToolName, ToolCategory> = {
  "inbox.summary": "read",
  "inbox.find": "read",
  "inbox.extract": "read",
  "inbox.draft": "read",
  "inbox.label": "unsupported",
  "inbox.unsubscribe": "unsupported",
  "files.inspect": "read",
  "files.read": "read",
  "forms.fill": "read",
  "forms.file": "submit",
  "calendar.find": "read",
  "calendar.create": "change",
  "calendar.move": "change",
  "calendar.remind": "change",
  "web.research": "read",
  "system.status": "read",
};

export function requiresApproval(tool: ToolName): boolean {
  const category = TOOL_POLICY[tool];
  return category === "change" || category === "submit";
}

export function isUnsupported(tool: ToolName): boolean {
  return TOOL_POLICY[tool] === "unsupported";
}

/** Why a tool cannot run yet, stated plainly rather than attempted. */
export const UNSUPPORTED_REASON: Partial<Record<ToolName, string>> = {
  "inbox.label":
    "Gmail is connected read-only, so I cannot apply labels in your mailbox. I can group messages inside this workspace instead, and labelling in Gmail needs the gmail.modify scope, which you have not granted.",
  "inbox.unsubscribe":
    "Unsubscribing submits a request on your behalf. This connection is read-only, so I can find the unsubscribe link and show it to you, but I cannot send it myself.",
};

export function newApproval(input: {
  userId: string;
  taskId: string;
  call: ToolCall;
  preview: ApprovalPreview;
  now: number;
  id?: string;
}): PendingApproval {
  return {
    id: input.id ?? crypto.randomUUID(),
    userId: input.userId,
    taskId: input.taskId,
    tool: input.call.tool,
    args: input.call.args,
    preview: input.preview,
    createdAt: input.now,
    expiresAt: input.now + APPROVAL_TTL_MS,
    status: "pending",
  };
}

export function approvalUsable(approval: PendingApproval | undefined, userId: string, now: number): { ok: boolean; reason?: string } {
  if (!approval) return { ok: false, reason: "no such approval" };
  if (approval.userId !== userId) return { ok: false, reason: "approval belongs to another account" };
  if (approval.status !== "pending") return { ok: false, reason: `approval already ${approval.status}` };
  if (now > approval.expiresAt) return { ok: false, reason: "approval expired" };
  return { ok: true };
}

/** Steps are shown as they matter; no running commentary. */
export function stepLine(kind: string, detail: string): string {
  return `${kind}: ${detail}`;
}
