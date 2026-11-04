import type { Config } from "tailwindcss";

export default {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // Matte black base and layered panels.
        night: "#0A0A0B",
        panel: "#121114",
        panelHi: "#17141A",
        // Warm hairline border; gold is for the deliberate 1px accents.
        edge: "#35302A",
        ink: "#EDE8E0",
        dim: "#A59F96",
        // Deep wine burgundy, the main accent surface.
        wine: "#4A0E1C",
        wineHi: "#5A1424",
        // Muted royal purple for secondary panels and hovers.
        plum: "#2E1A47",
        plumHi: "#3B2160",
        // Old gold, used sparingly for borders, icons and key numbers.
        gold: "#B08D3C",
        goldHi: "#C9A24B",
        // Status: muted green up, deeper red down, antique gold warn.
        safe: "#6FB58C",
        warn: "#D9B45F",
        danger: "#D2707A",
        // Legacy token kept so existing markup cannot reference an undefined color.
        signal: "#B08D3C",
      },
      fontFamily: {
        sans: ["Inter Tight", "Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
        display: ["Archivo", "Inter Tight", "system-ui", "sans-serif"],
        body: ["Inter Tight", "Inter", "system-ui", "sans-serif"],
      },
    },
  },
  plugins: [],
} satisfies Config;
