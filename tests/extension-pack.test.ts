import { describe, expect, it } from "vitest";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { inflateSync } from "node:zlib";
import { crc32, drawIcon, packExtension, zip } from "../scripts/pack-extension";

const root = join(__dirname, "..");
const manifest = JSON.parse(readFileSync(join(root, "extension/manifest.json"), "utf8"));

describe("extension manifest", () => {
  it("is Manifest V3 with only the permissions it needs", () => {
    expect(manifest.manifest_version).toBe(3);
    expect([...manifest.permissions].sort()).toEqual(["storage", "webNavigation"]);
    expect(manifest.host_permissions).toEqual(["https://www.robodeebo.online/*"]);
    expect(manifest.optional_permissions).toBeUndefined();
    expect(manifest.background).toEqual({ service_worker: "background.js" });
    expect(manifest.content_scripts[0].matches).toEqual(["http://*/*", "https://*/*"]);
    expect(manifest.content_scripts[0].js).toEqual(["config.js", "lib/core.js", "content.js"]);
  });

  it("documents every permission in extension/README.md", () => {
    const readme = readFileSync(join(root, "extension/README.md"), "utf8");
    for (const p of [...manifest.permissions, ...manifest.host_permissions, "http://*/*"]) expect(readme, p).toContain(p);
  });

  it("points the store build at the live scanner", () => {
    expect(readFileSync(join(root, "extension/config.js"), "utf8")).toContain('apiBase: "https://www.robodeebo.online"');
  });

  it("never sends page content: the content script only posts link URLs", () => {
    const content = readFileSync(join(root, "extension/content.js"), "utf8");
    expect(content).not.toMatch(/innerText|innerHTML|outerHTML|textContent\s*\)/);
    expect(content).not.toMatch(/\bfetch\(/);
    const bg = readFileSync(join(root, "extension/background.js"), "utf8");
    expect(bg).toContain("body: JSON.stringify({ url })");
  });
});

describe("extension packaging", () => {
  it("draws valid PNG icons", () => {
    const png = Buffer.from(drawIcon(16));
    expect(png.subarray(0, 8)).toEqual(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
    expect(png.readUInt32BE(16)).toBe(16);
    const idatLen = png.readUInt32BE(33);
    expect(png.toString("ascii", 37, 41)).toBe("IDAT");
    const raw = inflateSync(png.subarray(41, 41 + idatLen));
    expect(raw.length).toBe(16 * (16 * 4 + 1));
  });

  it("writes a zip whose entries carry correct CRCs", () => {
    const data = Buffer.from("hello");
    const out = zip([{ name: "a.txt", data }]);
    expect(out.readUInt32LE(0)).toBe(0x04034b50);
    expect(out.readUInt32LE(14)).toBe(crc32(data));
    expect(crc32(Buffer.from("123456789"))).toBe(0xcbf43926);
    expect(out.readUInt32LE(out.length - 22)).toBe(0x06054b50);
  });

  it("packs a loadable folder and a deterministic zip", () => {
    const a = packExtension({ out: ".extension-test-a", zipPath: ".extension-test-a.zip" });
    const first = readFileSync(a.zip!);
    const b = packExtension({ out: ".extension-test-a", zipPath: ".extension-test-a.zip" });
    expect(readFileSync(b.zip!).equals(first)).toBe(true);
    const built = JSON.parse(readFileSync(join(a.out, "manifest.json"), "utf8"));
    for (const icon of Object.values(built.icons) as string[]) expect(existsSync(join(a.out, icon))).toBe(true);
    expect(existsSync(join(a.out, "README.md"))).toBe(false);
    expect(first.includes(Buffer.from("manifest.json"))).toBe(true);
    rmSync(a.out, { recursive: true, force: true });
    rmSync(a.zip!, { force: true });
  });

  it("builds a test variant that talks to a local server without touching the store build", () => {
    const t = packExtension({ out: ".extension-test-b", zipPath: "", apiBase: "http://127.0.0.1:4599" });
    const built = JSON.parse(readFileSync(join(t.out, "manifest.json"), "utf8"));
    expect(built.host_permissions).toEqual(["http://127.0.0.1:4599/*"]);
    expect(built.name).toContain("test build");
    expect(readFileSync(join(t.out, "config.js"), "utf8")).toContain("http://127.0.0.1:4599");
    expect(readFileSync(join(root, "extension/config.js"), "utf8")).toContain("https://www.robodeebo.online");
    rmSync(t.out, { recursive: true, force: true });
    expect(() => packExtension({ out: ".extension-test-c", zipPath: "", apiBase: "file:///etc" })).toThrow();
    rmSync(join(root, ".extension-test-c"), { recursive: true, force: true });
  });
});
