import type { CalendarEvent, CopilotProfile, FileDoc, FormDoc, ResearchReport } from "./tools";
import type { PendingApproval, TaskMemory } from "./core";

export interface Reminder {
  id: string;
  title: string;
  at: string;
  /** A notification held until this moment; nothing fires before it. */
  holdUntil?: string;
  createdAt: number;
}

export interface CopilotState {
  profile: CopilotProfile;
  calendar: CalendarEvent[];
  reminders: Reminder[];
  forms: FormDoc[];
  files: FileDoc[];
  research: ResearchReport[];
  approvals: PendingApproval[];
  tasks: TaskMemory[];
}

export function emptyState(): CopilotState {
  return { profile: {}, calendar: [], reminders: [], forms: [], files: [], research: [], approvals: [], tasks: [] };
}

function asArray<T>(value: unknown, limit: number): T[] {
  return Array.isArray(value) ? (value as T[]).slice(-limit) : [];
}

/** Tolerant parse: a corrupt or partial blob degrades to empty collections. */
export function parseState(raw: string | null | undefined): CopilotState {
  if (!raw) return emptyState();
  try {
    const parsed = JSON.parse(raw) as Partial<CopilotState>;
    return {
      profile: typeof parsed.profile === "object" && parsed.profile ? (parsed.profile as CopilotProfile) : {},
      calendar: asArray<CalendarEvent>(parsed.calendar, 500),
      reminders: asArray<Reminder>(parsed.reminders, 200),
      forms: asArray<FormDoc>(parsed.forms, 100),
      files: asArray<FileDoc>(parsed.files, 100),
      research: asArray<ResearchReport>(parsed.research, 50),
      approvals: asArray<PendingApproval>(parsed.approvals, 100),
      tasks: asArray<TaskMemory>(parsed.tasks, 50),
    };
  } catch {
    return emptyState();
  }
}

/** Bound the document so one account cannot grow it without limit. */
export function serializeState(state: CopilotState): string {
  const bounded: CopilotState = {
    ...state,
    calendar: state.calendar.slice(-500),
    reminders: state.reminders.slice(-200),
    forms: state.forms.slice(-100),
    files: state.files.map((f) => ({ ...f, text: f.text?.slice(0, 4000) })).slice(-100),
    research: state.research.slice(-50),
    approvals: state.approvals.slice(-100),
    tasks: state.tasks.slice(-50),
  };
  return JSON.stringify(bounded).slice(0, 900_000);
}

export function pendingApprovals(state: CopilotState, now: number): PendingApproval[] {
  return state.approvals.filter((a) => a.status === "pending" && a.expiresAt > now);
}
