import type { Config } from "tailwindcss";

export default {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        night: "#06080f",
        panel: "#0e1424",
        edge: "#26314a",
        ink: "#f1eee3",
        dim: "#b9bfd0",
        signal: "#ff7a1a",
        gold: "#ffc857",
        porch: "#ffd79a",
        velvet: "#7a1f2b",
        safe: "#2ecc71",
        warn: "#f5b041",
        danger: "#ff4d4f",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
        display: ["Bungee", "Inter", "system-ui", "sans-serif"],
        marker: ["Permanent Marker", "Inter", "cursive"],
      },
    },
  },
  plugins: [],
} satisfies Config;
