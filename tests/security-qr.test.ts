import { describe, expect, it } from "vitest";
import QRCode from "qrcode";
import { classifyQrPayload, decodeQr, MAX_QR_IMAGE_BYTES, validateQrImage } from "@/lib/security/qr";

function qrRgba(text: string): { data: Uint8ClampedArray; width: number; height: number } {
  const qr = QRCode.create(text, { errorCorrectionLevel: "M" });
  const size = qr.modules.size;
  const quiet = 4;
  const scale = 6;
  const width = (size + quiet * 2) * scale;
  const height = width;
  const data = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const mx = Math.floor(x / scale) - quiet;
      const my = Math.floor(y / scale) - quiet;
      const dark = mx >= 0 && my >= 0 && mx < size && my < size && qr.modules.data[my * size + mx] === 1;
      const offset = (y * width + x) * 4;
      const value = dark ? 0 : 255;
      data[offset] = value;
      data[offset + 1] = value;
      data[offset + 2] = value;
      data[offset + 3] = 255;
    }
  }
  return { data, width, height };
}

describe("QR decoding", () => {
  it("decodes a URL QR code from raw RGBA pixels", () => {
    const url = "https://www.robodeebo.online/scan";
    const image = qrRgba(url);
    expect(decodeQr(image.data, image.width, image.height)).toBe(url);
  });

  it("decodes a plain-text QR code", () => {
    const image = qrRgba("hello from deebo");
    expect(decodeQr(image.data, image.width, image.height)).toBe("hello from deebo");
  });

  it("returns null for blank, tiny or malformed input instead of throwing", () => {
    const blank = new Uint8ClampedArray(64 * 64 * 4).fill(255);
    expect(decodeQr(blank, 64, 64)).toBeNull();
    expect(decodeQr(new Uint8ClampedArray(0), 0, 0)).toBeNull();
    expect(decodeQr(new Uint8ClampedArray(10), 64, 64)).toBeNull();
  });
});

describe("QR payload classification", () => {
  it("treats http(s) and domain-like text as links", () => {
    expect(classifyQrPayload("https://example.com/a?b=1")).toEqual({ kind: "url", url: "https://example.com/a?b=1" });
    expect(classifyQrPayload("  http://example.com  ")).toEqual({ kind: "url", url: "http://example.com/" });
    expect(classifyQrPayload("example.com/login")).toEqual({ kind: "url", url: "https://example.com/login" });
    expect(classifyQrPayload("www.example.co.uk")).toEqual({ kind: "url", url: "https://www.example.co.uk/" });
  });

  it("keeps dangerous schemes and free text as plain text", () => {
    for (const text of ["javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "Wi-Fi:S:network", "plain words", ""]) {
      const payload = classifyQrPayload(text);
      expect(payload.kind, text).toBe("text");
    }
    const hello = classifyQrPayload("hello");
    expect(hello.kind).toBe("text");
    if (hello.kind === "text") expect(hello.text).toBe("hello");
  });
});

describe("QR image validation", () => {
  it("accepts a normal image and rejects empty, oversized or non-image files", () => {
    expect(validateQrImage({ name: "code.png", size: 1024, type: "image/png" }).ok).toBe(true);
    expect(validateQrImage({ name: "code.jpg", size: 1024, type: "" }).ok).toBe(true);
    expect(validateQrImage({ name: "code.png", size: 0, type: "image/png" }).ok).toBe(false);
    expect(validateQrImage({ name: "huge.png", size: MAX_QR_IMAGE_BYTES + 1, type: "image/png" }).ok).toBe(false);
    const bad = validateQrImage({ name: "script.js", size: 12, type: "text/javascript" });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.error).toMatch(/not an image/);
  });
});
