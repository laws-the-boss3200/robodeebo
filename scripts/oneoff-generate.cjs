const path = require("path");
const sharp = require("sharp");
const dir = path.resolve("public/img");
const jobs = [
  { src: "IMG_1888.png", base: "IMG_1888", widths: [480, 832] },
  { src: "IMG_1887.png", base: "IMG_1887", widths: [400, 832] },
  { src: "IMG_1886.png", base: "IMG_1886", widths: [640, 1248] },
  { src: "IMG_1885.png", base: "IMG_1885", widths: [480, 832] },
  { src: "IMG_1884.jpeg", base: "IMG_1884", widths: [480, 832] },
];
(async () => {
  for (const job of jobs) {
    for (const width of job.widths) {
      const img = () => sharp(path.join(dir, job.src)).rotate().resize({ width, withoutEnlargement: true });
      await img().webp({ quality: 74, effort: 6 }).toFile(path.join(dir, `${job.base}-${width}.webp`));
      await img().avif({ quality: 48, effort: 5 }).toFile(path.join(dir, `${job.base}-${width}.avif`));
    }
  }
  await sharp(path.join(dir, "IMG_1888.png"))
    .rotate()
    .resize({ width: 1200, withoutEnlargement: false })
    .jpeg({ quality: 80, mozjpeg: true, progressive: true })
    .toFile(path.join(dir, "og-image.jpg"));
})();
