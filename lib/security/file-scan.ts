// File hash scanner helpers. The browser hashes the file with SHA-256 and
// sends only the hash. File contents never leave the device.

export const MAX_FILE_BYTES = 25 * 1024 * 1024;

/** File extensions accepted for hash lookup. Executables are included on purpose: they are the ones worth checking. */
export const ALLOWED_EXTENSIONS = new Set([
  "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "md",
  "zip", "rar", "7z", "tar", "gz", "iso", "img",
  "exe", "dll", "msi", "bat", "cmd", "ps1", "scr", "com", "jar", "apk", "dmg", "pkg", "sh",
  "js", "mjs", "vbs", "hta", "lnk", "html", "htm", "svg",
  "png", "jpg", "jpeg", "gif", "webp", "bmp", "mp3", "mp4", "mov", "wav",
]);

export const SHA256_RE = /^[a-f0-9]{64}$/;

export function extensionOf(name: string): string {
  const clean = String(name ?? "").trim().toLowerCase();
  const idx = clean.lastIndexOf(".");
  if (idx <= 0 || idx === clean.length - 1) return "";
  return clean.slice(idx + 1).slice(0, 12);
}

/** Validate a file before hashing. Size limit and type check. */
export function validateFileForScan(input: { name?: string; size?: number; type?: string }): { ok: true; ext: string } | { ok: false; error: string } {
  const name = String(input?.name ?? "").trim();
  const size = typeof input?.size === "number" ? input.size : 0;
  if (!name) return { ok: false, error: "Choose a file to scan." };
  if (size <= 0) return { ok: false, error: "The file is empty, so there is nothing to hash." };
  if (size > MAX_FILE_BYTES) return { ok: false, error: "That file is larger than 25 MB. Pick a smaller file." };
  const ext = extensionOf(name);
  if (!ext || !ALLOWED_EXTENSIONS.has(ext)) return { ok: false, error: "This file type is not supported for scanning. Choose a document, archive, image, script or program." };
  return { ok: true, ext };
}

/** SHA-256 hex digest of raw file bytes. Works in browsers and Node. */
export async function sha256FileHex(data: ArrayBuffer | Uint8Array): Promise<string> {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  const digest = await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function isSha256Hex(value: unknown): value is string {
  return typeof value === "string" && SHA256_RE.test(value);
}
