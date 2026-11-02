import { describe, expect, it } from "vitest";
import { EICAR_SIGNATURE, scanAttachment, sha256Hex } from "@/lib/security/attachments";

const NOW = 1_800_000_000_000;
const EICAR = `X5O!P%@AP[4\\PZX54(P^)7CC)7}$${EICAR_SIGNATURE}!$H+H*`;

function fake(status: number, body?: unknown): typeof fetch {
  return (async () => new Response(body === undefined ? null : JSON.stringify(body), { status })) as unknown as typeof fetch;
}

describe("attachment scanning", () => {
  it("hashes the bytes and scans a clean text file", async () => {
    const scan = await scanAttachment({ name: "notes.txt", size: 11, text: "hello world", now: NOW });
    expect(scan.verdict).toBe("safe");
    expect(scan.quarantined).toBe(false);
    expect(scan.hash).toBe(await sha256Hex("hello world"));
    expect(scan.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(scan.checks.map((c) => c.id)).toEqual(["name", "signature", "structure", "reputation"]);
    expect(scan.reason).toMatch(/No VirusTotal key/);
  });

  it("knows the standard EICAR test string and quarantines it", async () => {
    const scan = await scanAttachment({ name: "eicar.com.txt", size: EICAR.length, text: EICAR, now: NOW });
    expect(scan.verdict).toBe("flagged");
    expect(scan.quarantined).toBe(true);
    expect(scan.checks.find((c) => c.id === "signature")?.state).toBe("fail");
    expect(scan.reason).toMatch(/EICAR/);
  });

  it("flags name tricks before anything is opened", async () => {
    const scan = await scanAttachment({ name: "invoice.pdf.exe", size: 120, mime: "application/pdf", text: "MZ", now: NOW });
    expect(scan.verdict).toBe("flagged");
    expect(scan.quarantined).toBe(true);
    expect(scan.reason).toMatch(/double extension|executable/);
    expect(scan.reason).toMatch(/not opened/);
  });

  it("flags a hash that VirusTotal knows is malicious", async () => {
    const scan = await scanAttachment({
      name: "report.pdf",
      size: 10,
      text: "body",
      vtKey: "vt",
      now: NOW,
      fetcher: fake(200, { data: { attributes: { last_analysis_stats: { malicious: 3, undetected: 7 } } } }),
    });
    expect(scan.verdict).toBe("flagged");
    expect(scan.reason).toContain("3 of 10 engines");
  });

  it("accepts a hash that engines reported clean", async () => {
    const scan = await scanAttachment({
      name: "report.pdf",
      size: 10,
      text: "body",
      vtKey: "vt",
      now: NOW,
      fetcher: fake(200, { data: { attributes: { last_analysis_stats: { malicious: 0, undetected: 40, harmless: 5 } } } }),
    });
    expect(scan.verdict).toBe("safe");
    expect(scan.checks.find((c) => c.id === "reputation")?.detail).toContain("None of 45");
  });

  it("does not call an unknown hash clean", async () => {
    const scan = await scanAttachment({ name: "new.txt", size: 5, text: "fresh", vtKey: "vt", now: NOW, fetcher: fake(404) });
    expect(scan.verdict).toBe("safe");
    expect(scan.reason).toMatch(/never seen this hash, which is not the same as clean/);
  });

  it("reports a rejected or failed reputation lookup instead of hiding it", async () => {
    const rejected = await scanAttachment({ name: "a.txt", size: 2, text: "hi", vtKey: "bad", now: NOW, fetcher: fake(401) });
    expect(rejected.checks.find((c) => c.id === "reputation")?.state).toBe("skipped");
    expect(rejected.reason).toMatch(/rejected the API key/);

    const failed = await scanAttachment({ name: "a.txt", size: 2, text: "hi", vtKey: "vt", now: NOW, fetcher: fake(500) });
    expect(failed.reason).toMatch(/lookup failed/);
  });
});
