/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: "class",
  content: ["./src/**/*.{js,jsx,ts,tsx}"],
  presets: [require("nativewind/preset")],
  theme: {
    extend: {
      fontFamily: {
        display: ["Space Grotesk", "Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        sans: ["Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      colors: {
        soc: {
          bg: "#050505",
          surface: "#0C0C0C",
          nested: "#121212",
          elevated: "#161616",
          card: "#0C0C0C",
          border: "rgba(255, 255, 255, 0.12)",
          brass: "#E6C280",
          crimson: "#EF4444",
          white: "#FFFFFF",
        },
      },
      borderRadius: {
        soc: "4px",
      },
    },
  },
  plugins: [],
};
