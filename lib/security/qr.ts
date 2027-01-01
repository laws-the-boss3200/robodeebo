// QR helpers. Decoding runs entirely in the browser with jsQR on raw pixel
// data; nothing is uploaded. The decoded text is classified, and only a link
// is sent to the existing scanner.

import jsQR from "jsqr";

export type QrPayload = { kind: "url"; url: string } | { kind: "text"; text: string };

/** Decode a QR code from RGBA pixel data. Returns null when nothing decodes. */
export function decodeQr(data: Uint8ClampedArray | Uint8Array, width: number, height: number): string | null {
  if (!data || width <= 0 || height <= 0) return null;
  if (data.length < width * height * 4) return null;
  const pixels = data instanceof Uint8ClampedArray ? data : new Uint8ClampedArray(data.buffer, data.byteOffset, data.byteLength);
  try {
    const result = jsQR(pixels, width, height, { inversionAttempts: "attemptBoth" });
    const text = result?.data?.trim() ?? "";
    return text || null;
  } catch {
    return null;
  }
}

const DOMAIN_LIKE = /^(?:www\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?(?:[/?#]\S*)?$/i;

/**
 * Turn decoded QR text into a link or plain text. Only http(s) links become
 * URLs; dangerous schemes such as javascript: stay plain text and are never
 * opened or scanned.
 */
export function classifyQrPayload(text: string): QrPayload {
  const trimmed = String(text ?? "").trim();
  if (!trimmed) return { kind: "text", text: "" };
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const url = new URL(trimmed);
      if (url.protocol === "http:" || url.protocol === "https:") return { kind: "url", url: url.toString() };
    } catch {
      return { kind: "text", text: trimmed };
    }
  }
  if (DOMAIN_LIKE.test(trimmed)) {
    try {
      const url = new URL(`https://${trimmed}`);
      if (url.hostname.includes(".")) return { kind: "url", url: url.toString() };
    } catch {
      return { kind: "text", text: trimmed };
    }
  }
  return { kind: "text", text: trimmed };
}

/** Size cap for QR image uploads, in bytes. */
export const MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024;

export function validateQrImage(input: { name?: string; size: number; type?: string }): { ok: true } | { ok: false; error: string } {
  if (!input || typeof input.size !== "number" || input.size <= 0) return { ok: false, error: "Choose an image file with a QR code." };
  if (input.size > MAX_QR_IMAGE_BYTES) return { ok: false, error: "That image is larger than 10 MB. Pick a smaller one." };
  const type = (input.type ?? "").toLowerCase();
  const typeOk = type.startsWith("image/");
  const nameOk = /\.(png|jpe?g|webp|gif|bmp)$/i.test(input.name ?? "");
  if (!typeOk && !nameOk) return { ok: false, error: "That is not an image. Choose a PNG, JPEG, WebP, GIF or BMP file." };
  return { ok: true };
}
