"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { classifyQrPayload, decodeQr, validateQrImage, type QrPayload } from "@/lib/security/qr";

interface ScanResult {
  verdict: "safe" | "caution" | "avoid";
  destination: string;
  confidence: string;
  redFlags: string[];
  notes: string[];
  cached?: boolean;
}

const VERDICT_TONE: Record<ScanResult["verdict"], string> = {
  safe: "border-safe/40 bg-safe/10 text-safe",
  caution: "border-gold/60 bg-wine text-goldHi",
  avoid: "border-danger/50 bg-danger/10 text-danger",
};

const VERDICT_LABEL: Record<ScanResult["verdict"], string> = {
  safe: "Safe",
  caution: "Caution",
  avoid: "Avoid",
};

async function imageDataFromFile(file: File): Promise<{ data: Uint8ClampedArray; width: number; height: number }> {
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    throw new Error("Could not read that image. Try a PNG or JPEG screenshot of the QR code.");
  }
  const maxSide = 1200;
  const scale = Math.min(1, maxSide / Math.max(bitmap.width, bitmap.height));
  const width = Math.max(1, Math.round(bitmap.width * scale));
  const height = Math.max(1, Math.round(bitmap.height * scale));
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("This browser could not prepare the image.");
  ctx.drawImage(bitmap, 0, 0, width, height);
  bitmap.close?.();
  const image = ctx.getImageData(0, 0, width, height);
  return { data: image.data, width, height };
}

export default function QrScanner() {
  const [mode, setMode] = useState<"upload" | "camera">("upload");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [decoded, setDecoded] = useState<string | null>(null);
  const [payload, setPayload] = useState<QrPayload | null>(null);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [scanBusy, setScanBusy] = useState(false);
  const [cameraOn, setCameraOn] = useState(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  const stopCamera = useCallback(() => {
    streamRef.current?.getTracks().forEach((track) => track.stop());
    streamRef.current = null;
    if (videoRef.current) videoRef.current.srcObject = null;
    setCameraOn(false);
  }, []);

  useEffect(() => () => stopCamera(), [stopCamera]);

  const handleDecoded = useCallback(async (text: string) => {
    setDecoded(text);
    const parsed = classifyQrPayload(text);
    setPayload(parsed);
    setScan(null);
    if (parsed.kind !== "url") return;
    setScanBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: parsed.url }),
      });
      const body = (await res.json()) as ScanResult & { ok?: boolean; error?: string };
      if (!res.ok || !body.ok) {
        setError(body.error ?? "The link scanner could not check that link right now.");
        return;
      }
      setScan(body);
    } catch {
      setError("Could not reach the link scanner. Check your connection and try again.");
    } finally {
      setScanBusy(false);
    }
  }, []);

  const onFile = async (file: File) => {
    setError(null);
    setNotice(null);
    setDecoded(null);
    setPayload(null);
    setScan(null);
    const valid = validateQrImage({ name: file.name, size: file.size, type: file.type });
    if (!valid.ok) {
      setError(valid.error);
      return;
    }
    try {
      const image = await imageDataFromFile(file);
      const text = decodeQr(image.data, image.width, image.height);
      if (!text) {
        setNotice("No QR code was found in that image. Try a clearer or closer screenshot.");
        return;
      }
      await handleDecoded(text);
    } catch (e) {
      setError(e instanceof Error ? e.message : "That image could not be read.");
    }
  };

  const startCamera = async () => {
    setError(null);
    setNotice(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setError("This browser does not support camera access. Upload an image of the QR code instead.");
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
      streamRef.current = stream;
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play().catch(() => undefined);
      }
      setCameraOn(true);
    } catch {
      setError("Camera access was denied or unavailable. Allow camera access in your browser, or upload an image instead.");
    }
  };

  const scanCameraFrame = async () => {
    const video = videoRef.current;
    if (!video || !video.videoWidth || !video.videoHeight) {
      setError("The camera is not ready yet. Wait a moment and try again.");
      return;
    }
    setError(null);
    const canvas = document.createElement("canvas");
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) return;
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const text = decodeQr(image.data, canvas.width, canvas.height);
    if (!text) {
      setNotice("No QR code seen in this frame. Point the camera at the code and try again.");
      return;
    }
    setNotice(null);
    stopCamera();
    await handleDecoded(text);
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold sm:text-2xl">QR scanner</h1>
        <p className="mt-1 text-sm text-dim">
          Decode a QR code from an image or your camera. Links are checked by the Robo Deebo link scanner. Nothing is uploaded:
          decoding runs in your browser.
        </p>
      </div>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="QR code source">
        <div className="flex gap-2" role="tablist" aria-label="QR source">
          <button
            role="tab"
            aria-selected={mode === "upload"}
            onClick={() => {
              setMode("upload");
              stopCamera();
            }}
            className={`inline-flex min-h-11 items-center rounded-lg px-3 py-2 text-sm font-semibold ${mode === "upload" ? "bg-wine text-ink" : "text-dim hover:text-ink"}`}
          >
            Upload image
          </button>
          <button
            role="tab"
            aria-selected={mode === "camera"}
            onClick={() => setMode("camera")}
            className={`inline-flex min-h-11 items-center rounded-lg px-3 py-2 text-sm font-semibold ${mode === "camera" ? "bg-wine text-ink" : "text-dim hover:text-ink"}`}
          >
            Use camera
          </button>
        </div>

        {mode === "upload" && (
          <div className="mt-4">
            <label className="tap inline-flex cursor-pointer rounded-lg border border-gold/30 px-4 text-sm font-semibold">
              Choose a QR image
              <input
                type="file"
                accept="image/png,image/jpeg,image/webp,image/gif,image/bmp"
                className="hidden"
                aria-label="QR image file"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void onFile(file);
                  e.currentTarget.value = "";
                }}
              />
            </label>
            <p className="mt-2 text-xs text-dim">PNG, JPEG, WebP, GIF or BMP, up to 10 MB.</p>
          </div>
        )}

        {mode === "camera" && (
          <div className="mt-4 space-y-3">
            <video ref={videoRef} playsInline muted className={`w-full max-w-sm rounded-lg border border-gold/25 bg-night ${cameraOn ? "" : "hidden"}`} aria-label="Camera preview" />
            <div className="flex flex-wrap gap-2">
              {!cameraOn ? (
                <button onClick={startCamera} className="tap rounded-lg bg-wine px-4 text-sm font-bold text-ink">Start camera</button>
              ) : (
                <>
                  <button onClick={scanCameraFrame} className="tap rounded-lg bg-wine px-4 text-sm font-bold text-ink">Scan frame</button>
                  <button onClick={stopCamera} className="tap rounded-lg border border-gold/25 px-4 text-sm font-semibold">Stop camera</button>
                </>
              )}
            </div>
            <p className="text-xs text-dim">Camera access is only used to read the QR code in front of you. No image or video leaves your device.</p>
          </div>
        )}

        {notice && <p role="status" className="mt-4 text-sm text-goldHi">{notice}</p>}
        {error && (
          <p role="alert" className="mt-4 rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
            {error}
          </p>
        )}
      </section>

      {decoded !== null && payload && (
        <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Decoded QR content" data-testid="qr-result">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Decoded content</h2>
          <p className="mt-2 break-all rounded-lg border border-gold/20 bg-night/60 p-3 font-mono text-xs">{decoded}</p>

          {payload.kind === "text" ? (
            <p className="mt-3 text-sm text-dim">This QR code contains text, not a web link. There is no link to scan.</p>
          ) : (
            <>
              <p className="mt-3 break-all text-sm">
                <span className="text-dim">Link: </span>
                <span className="font-mono">{payload.url}</span>
              </p>
              {scanBusy && <p role="status" className="mt-3 text-sm text-dim">Checking this link with the Robo Deebo scanner…</p>}
              {scan && (
                <div className="mt-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`rounded-md border px-2.5 py-1 text-sm font-bold ${VERDICT_TONE[scan.verdict]}`}>{VERDICT_LABEL[scan.verdict]}</span>
                    <span className="text-xs text-dim">{scan.cached ? "cached result" : "fresh scan"}</span>
                  </div>
                  <p className="mt-2 text-sm">{scan.confidence}</p>
                  {scan.destination && scan.destination !== payload.url && (
                    <p className="mt-1 break-all font-mono text-[11px] text-dim">Goes to: {scan.destination}</p>
                  )}
                  {scan.redFlags.length > 0 && (
                    <div className="mt-3">
                      <p className="text-xs font-semibold uppercase tracking-wider text-danger">Red flags</p>
                      <ul className="mt-1 list-disc pl-5 text-sm">
                        {scan.redFlags.map((flag) => (
                          <li key={flag}>{flag}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {scan.notes.length > 0 && (
                    <div className="mt-3">
                      <p className="text-xs font-semibold uppercase tracking-wider text-dim">Could not check</p>
                      <ul className="mt-1 list-disc pl-5 text-xs text-dim">
                        {scan.notes.map((note) => (
                          <li key={note}>{note}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </section>
      )}
    </div>
  );
}
