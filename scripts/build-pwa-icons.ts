// Builds the PWA icon PNGs in public/icons from the same helmet drawing the
// extension icons use. Run: npx tsx scripts/build-pwa-icons.ts
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { drawIcon } from "./pack-extension";

const dir = join(__dirname, "..", "public", "icons");
mkdirSync(dir, { recursive: true });

const icons: [number, string][] = [
  [32, "icon-32.png"],
  [96, "badge-96.png"],
  [180, "icon-180.png"],
  [192, "icon-192.png"],
  [512, "icon-512.png"],
];

for (const [size, name] of icons) {
  writeFileSync(join(dir, name), drawIcon(size));
  console.log(`wrote public/icons/${name} (${size}x${size})`);
}
