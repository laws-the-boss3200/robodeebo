// Packs the browser extension in extension/ into a loadable folder and a .zip.
//
//   npm run pack:extension                      -> .extension-build/ + public/downloads/robodeebo-extension.zip
//   tsx scripts/pack-extension.ts --api http://127.0.0.1:4599 --out .extension-test --zip ""
//                                               -> a local test build that talks to a test server
//
// Icons are drawn here (PNG) so the repository stays text-only. The zip is
// deterministic: same source, same bytes.
import { cpSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { deflateSync } from "node:zlib";

const ROOT = join(__dirname, "..");
const SRC = join(ROOT, "extension");
const SKIP = new Set(["README.md"]);

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf("--" + name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1]! : fallback;
}

// ---------- CRC32 (PNG chunks and zip entries) ----------

const CRC_TABLE = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

export function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// ---------- icon: dark helmet with a glowing red visor ----------

type RGBA = [number, number, number, number];

function inRoundRect(x: number, y: number, x0: number, y0: number, x1: number, y1: number, r: number): boolean {
  if (x < x0 || x > x1 || y < y0 || y > y1) return false;
  const cx = Math.min(Math.max(x, x0 + r), x1 - r);
  const cy = Math.min(Math.max(y, y0 + r), y1 - r);
  return (x - cx) ** 2 + (y - cy) ** 2 <= r * r;
}

/** Colour of the icon at a point in a 64x64 design space. */
function shade(x: number, y: number): RGBA {
  if (inRoundRect(x, y, 14, 25, 50, 37, 6)) return [227, 38, 47, 255]; // visor
  if (inRoundRect(x, y, 11, 23, 53, 39, 8)) return [120, 16, 24, 255]; // visor glow rim
  if (inRoundRect(x, y, 24, 44, 40, 47, 1.5)) return [42, 46, 58, 255]; // grille
  if (inRoundRect(x, y, 8, 14, 56, 54, 13)) return [27, 28, 34, 255]; // helmet
  if (inRoundRect(x, y, 3, 26, 10, 40, 3) || inRoundRect(x, y, 54, 26, 61, 40, 3)) return [47, 53, 66, 255]; // ears
  if (inRoundRect(x, y, 30, 4, 34, 14, 2)) return [47, 53, 66, 255]; // antenna
  if ((x - 32) ** 2 + (y - 6) ** 2 <= 16) return [176, 141, 60, 255]; // antenna light (gold)
  return [0, 0, 0, 0];
}

export function drawIcon(size: number): Uint8Array {
  const ss = 4;
  const raw = new Uint8Array(size * (size * 4 + 1));
  for (let py = 0; py < size; py++) {
    raw[py * (size * 4 + 1)] = 0; // filter: none
    for (let px = 0; px < size; px++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const [cr, cg, cb, ca] = shade(((px + (sx + 0.5) / ss) / size) * 64, ((py + (sy + 0.5) / ss) / size) * 64);
          r += cr * ca; g += cg * ca; b += cb * ca; a += ca;
        }
      }
      const o = py * (size * 4 + 1) + 1 + px * 4;
      raw[o] = a ? Math.round(r / a) : 0;
      raw[o + 1] = a ? Math.round(g / a) : 0;
      raw[o + 2] = a ? Math.round(b / a) : 0;
      raw[o + 3] = Math.round(a / (ss * ss));
    }
  }
  const chunk = (type: string, data: Uint8Array) => {
    const out = Buffer.alloc(12 + data.length);
    out.writeUInt32BE(data.length, 0);
    out.write(type, 4, "ascii");
    Buffer.from(data).copy(out, 8);
    out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
    return out;
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", new Uint8Array(0)),
  ]);
}

// ---------- zip (stored entries, fixed timestamps) ----------

export function zip(files: { name: string; data: Uint8Array }[]): Buffer {
  const DOS_TIME = 0; // 00:00:00
  const DOS_DATE = ((2026 - 1980) << 9) | (12 << 5) | 31; // 2026-12-31
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const f of [...files].sort((a, b) => a.name.localeCompare(b.name))) {
    const name = Buffer.from(f.name, "utf8");
    const crc = crc32(f.data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // utf-8 names
    local.writeUInt16LE(0, 8); // stored
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(f.data.length, 18);
    local.writeUInt32LE(f.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    locals.push(local, name, Buffer.from(f.data));
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(DOS_TIME, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(f.data.length, 20);
    central.writeUInt32LE(f.data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);
    offset += 30 + name.length + f.data.length;
  }
  const cd = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

function listFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) listFiles(p, out);
    else out.push(p);
  }
  return out;
}

export function packExtension(options: { out: string; zipPath: string; apiBase?: string }) {
  const out = join(ROOT, options.out);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  for (const file of listFiles(SRC)) {
    const rel = relative(SRC, file);
    if (SKIP.has(rel)) continue;
    mkdirSync(dirname(join(out, rel)), { recursive: true });
    cpSync(file, join(out, rel));
  }

  const manifest = JSON.parse(readFileSync(join(SRC, "manifest.json"), "utf8"));
  const icons: Record<string, string> = {};
  mkdirSync(join(out, "icons"), { recursive: true });
  for (const size of [16, 32, 48, 128]) {
    writeFileSync(join(out, "icons", "icon" + size + ".png"), drawIcon(size));
    icons[String(size)] = "icons/icon" + size + ".png";
  }
  manifest.icons = icons;
  manifest.action.default_icon = { "16": icons["16"], "32": icons["32"] };

  if (options.apiBase) {
    const api = new URL(options.apiBase);
    if (!/^https?:$/.test(api.protocol)) throw new Error("--api must be an http(s) URL");
    writeFileSync(join(out, "config.js"), "// Test build: scans go to a local test server.\nglobalThis.RoboDeeboConfig = Object.freeze({ apiBase: " + JSON.stringify(api.origin) + " });\n");
    manifest.host_permissions = [api.origin + "/*"];
    manifest.name = manifest.name + " (test build)";
  }
  writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");

  if (options.zipPath) {
    const files = listFiles(out).map((p) => ({ name: relative(out, p).split("\\").join("/"), data: readFileSync(p) }));
    const zipFile = join(ROOT, options.zipPath);
    mkdirSync(dirname(zipFile), { recursive: true });
    writeFileSync(zipFile, zip(files));
    return { out, zip: zipFile, files: files.length };
  }
  return { out, zip: null, files: listFiles(out).length };
}

if (require.main === module) {
  const result = packExtension({
    out: arg("out", ".extension-build"),
    zipPath: arg("zip", "public/downloads/robodeebo-extension.zip"),
    apiBase: arg("api", "") || undefined,
  });
  console.log("Packed " + result.files + " files into " + relative(ROOT, result.out) + (result.zip ? " and " + relative(ROOT, result.zip) : ""));
}
