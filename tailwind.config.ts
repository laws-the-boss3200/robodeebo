import type { Config } from "tailwindcss";

export default {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        night: "#0b0d12",
        panel: "#161922",
        edge: "#2a2e3a",
        ink: "#e8eaf0",
        dim: "#9aa0b4",
        signal: "#ff7a1a",
        safe: "#2ecc71",
        warn: "#f5b041",
        danger: "#ff4d4f",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
} satisfies Config;
