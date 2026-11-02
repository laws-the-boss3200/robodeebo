import { describe, expect, it } from "vitest";
import {
  assertResearchUrl,
  calendarConflict,
  draftReply,
  extractItems,
  fillForm,
  findMessages,
  findOpenSlots,
  inspectFile,
  research,
  summarizeInbox,
  type ToolContext,
} from "@/lib/copilot/tools";
import type { StoredMessage } from "@/lib/mail/types";

const NOW = 1_800_000_000_000;

function message(overrides: Partial<StoredMessage> = {}): StoredMessage {
  return {
    id: "m1",
    fromName: "Ada",
    fromAddress: "ada@example.com",
    fromDomain: "example.com",
    replyTo: null,
    subject: "Invoice 4471",
    snippet: "Please review the invoice by 2026-11-09 and send payment.",
    receivedAt: NOW,
    linkCount: 1,
    verdict: "cleared",
    quarantined: false,
    tactics: [],
    sender: { spf: "pass", dkim: "pass", dmarc: "pass", aligned: true, displayNameSpoof: false, newDomain: false, knownSender: true, reasons: [] },
    links: [{ original: "https://example.com/inv", finalUrl: "https://example.com/inv", verdict: "safe", reason: "clean", sources: ["URLhaus"], hops: 0 }],
    reasons: [],
    scannedAt: NOW,
    ...overrides,
  };
}

const ctx = (overrides: Partial<ToolContext> = {}): ToolContext => ({
  userId: "u1",
  messages: [message()],
  profile: { fullName: "Ada Lovelace", email: "ada@example.com" },
  calendar: [],
  forms: [],
  files: [],
  research: [],
  now: NOW,
  ...overrides,
});

describe("file danger checks", () => {
  it("blocks executables and double extensions without opening them", () => {
    expect(inspectFile({ name: "invoice.pdf.exe", size: 10 }).danger).toBe("dangerous");
    expect(inspectFile({ name: "setup.exe", size: 10 }).openable).toBe(false);
    expect(inspectFile({ name: "budget.xlsm", size: 10 }).reasons.join(" ")).toMatch(/macro/);
  });

  it("tests readable structure and flags formula injection", () => {
    const csv = inspectFile({ name: "rows.csv", size: 30, text: "a,b\n1,2\n3,4" });
    expect(csv.danger).toBe("clean");
    expect(csv.structure).toMatchObject({ format: "csv", rows: 2, fields: 2, valid: true });

    const injected = inspectFile({ name: "rows.csv", size: 30, text: "a,b\n=cmd|'/c calc',2" });
    expect(injected.danger).toBe("dangerous");
    expect(injected.reasons.join(" ")).toMatch(/formula injection/);

    expect(inspectFile({ name: "bad.json", size: 5, text: "{nope" }).danger).toBe("dangerous");
  });

  it("warns about personal data without printing it", () => {
    const result = inspectFile({ name: "notes.txt", size: 20, text: "ssn 123-45-6789" });
    expect(result.danger).toBe("caution");
    expect(result.pii.join(" ")).toMatch(/social security/);
    expect(JSON.stringify(result)).not.toContain("123-45-6789");
  });
});

describe("form filling", () => {
  const form = {
    id: "f1",
    name: "Vendor form",
    createdAt: NOW,
    fields: [
      { id: "name", label: "Full name", type: "text" as const, required: true },
      { id: "email", label: "Email", type: "email" as const, required: true },
      { id: "ssn", label: "SSN", type: "text" as const, required: true },
    ],
  };

  it("fills only from the user's own profile", () => {
    const result = fillForm(form, { fullName: "Ada Lovelace", email: "ada@example.com" });
    const data = result.data as { filled: Record<string, string>; blanks: string[]; ready: boolean };
    expect(data.filled.name).toBe("Ada Lovelace");
    expect(data.filled.email).toBe("ada@example.com");
    expect(data.blanks).toContain("SSN");
    expect(data.ready).toBe(false);
    expect(result.needs?.join(" ")).toMatch(/will not guess/);
  });

  it("never invents personal data when the profile is empty", () => {
    const result = fillForm(form, {});
    const data = result.data as { filled: Record<string, string>; blanks: string[] };
    expect(Object.keys(data.filled)).toHaveLength(0);
    expect(data.blanks).toEqual(["Full name", "Email", "SSN"]);
  });
});

describe("calendar", () => {
  it("finds open slots around existing events", () => {
    const result = findOpenSlots(
      ctx({ calendar: [{ id: "e1", title: "Sync", start: "2026-11-05T10:00:00.000Z", end: "2026-11-05T11:00:00.000Z", attendees: [], createdAt: NOW, updatedAt: NOW }] }),
      "2026-11-05",
      30,
    );
    const slots = (result.data as { slots: { start: string; end: string }[] }).slots;
    expect(slots.length).toBeGreaterThan(0);
    expect(slots.some((s) => s.start === "2026-11-05T09:00:00.000Z")).toBe(true);
    expect(slots.some((s) => s.start === "2026-11-05T10:00:00.000Z")).toBe(false);
  });

  it("detects overlaps and bad ranges", () => {
    const calendar = [{ id: "e1", title: "Sync", start: "2026-11-05T10:00:00.000Z", end: "2026-11-05T11:00:00.000Z", attendees: [], createdAt: NOW, updatedAt: NOW }];
    expect(calendarConflict(ctx({ calendar }), "2026-11-05T10:30:00Z", "2026-11-05T11:30:00Z").conflict?.id).toBe("e1");
    expect(calendarConflict(ctx({ calendar }), "2026-11-05T10:00:00Z", "2026-11-05T10:30:00Z", "e1").conflict).toBeNull();
    expect(calendarConflict(ctx({ calendar }), "2026-11-05T11:00:00Z", "2026-11-05T10:00:00Z").valid).toBe(false);
  });
});

describe("web research", () => {
  it("refuses internal addresses and non-http schemes", () => {
    expect(assertResearchUrl("http://127.0.0.1/admin").ok).toBe(false);
    expect(assertResearchUrl("http://localhost:8080/").ok).toBe(false);
    expect(assertResearchUrl("http://10.0.0.5/").ok).toBe(false);
    expect(assertResearchUrl("file:///etc/passwd").ok).toBe(false);
    expect(assertResearchUrl("https://example.com").ok).toBe(true);
  });

  it("reads a page and cites it, without submitting anything", async () => {
    const fetcher = (async () => new Response("<title>Report</title><p>A sentence long enough to include in the summary of the page we read.</p>", { status: 200 })) as unknown as typeof fetch;
    const result = await research(ctx({ fetcher }), "https://example.com/report");
    expect(result.ok).toBe(true);
    expect(result.message).toContain("Source: https://example.com/report");
    expect(result.message).toContain("nothing was submitted");
  });

  it("is honest when a page fails", async () => {
    const fetcher = (async () => new Response("nope", { status: 503 })) as unknown as typeof fetch;
    const result = await research(ctx({ fetcher }), "https://example.com/down");
    expect(result.ok).toBe(false);
    expect(result.message).toMatch(/HTTP 503/);
  });
});

describe("inbox assistance", () => {
  it("summarises the inbox with quarantine counts", () => {
    const result = summarizeInbox(ctx({ messages: [message(), message({ id: "m2", quarantined: true, subject: "Final notice" })] }));
    expect(result.message).toContain("2 message(s) stored");
    expect(result.message).toContain("1 held at the door");
    expect(result.verified).toBe(true);
  });

  it("says plainly when a search finds nothing", () => {
    const result = findMessages(ctx(), "quarterly tax return");
    expect(result.message).toContain("found nothing matching");
  });

  it("extracts dates it can pin down and refuses to guess the rest", () => {
    const result = extractItems(ctx(), "m1");
    const data = result.data as { dates: string[]; unresolved: string[]; tasks: string[] };
    expect(data.dates).toContain("2026-11-09");
    expect(result.message).toContain("I will not guess");
    expect(result.message).toContain("Attachments: not kept");
  });

  it("drafts a reply only when it has the user's name, and never sends", () => {
    const missing = draftReply(ctx({ profile: {} }), "m1");
    expect(missing.ok).toBe(false);
    expect(missing.needs).toContain("your name");

    const draft = draftReply(ctx(), "m1");
    expect(draft.ok).toBe(true);
    expect(draft.message).toContain("Draft (not sent)");
    expect((draft.data as { sent: boolean }).sent).toBe(false);
  });
});
