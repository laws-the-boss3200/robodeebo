import type { CalendarEvent, CopilotProfile, FileDoc, FormDoc, ResearchReport } from "./tools";
import type { PendingApproval, TaskMemory } from "./core";
import type { BreachReport } from "../security/breach";

export interface ScamRecord {
  at: number;
  verdict: "safe" | "flagged";
  reason: string;
}

export interface CopilotSecurity {
  breach: BreachReport | null;
  breachHistory: BreachReport[];
  /** Message content is never stored; only the verdict and reason. */
  scams: ScamRecord[];
}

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
  security: CopilotSecurity;
}

export function emptyState(): CopilotState {
  return {
    profile: {},
    calendar: [],
    reminders: [],
    forms: [],
    files: [],
    research: [],
    approvals: [],
    tasks: [],
    security: { breach: null, breachHistory: [], scams: [] },
  };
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
      security: {
        breach: parsed.security?.breach ?? null,
        breachHistory: asArray<BreachReport>(parsed.security?.breachHistory, 10),
        scams: asArray<ScamRecord>(parsed.security?.scams, 20),
      },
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
    security: {
      breach: state.security.breach,
      breachHistory: state.security.breachHistory.slice(-10),
      scams: state.security.scams.slice(-20),
    },
  };
  return JSON.stringify(bounded).slice(0, 900_000);
}

export function pendingApprovals(state: CopilotState, now: number): PendingApproval[] {
  return state.approvals.filter((a) => a.status === "pending" && a.expiresAt > now);
}
