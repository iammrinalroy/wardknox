import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        obsidian: {
          950: "#070b12",
          900: "#0c121e",
          800: "#121b2d",
          700: "#1d2940",
        },
      },
    },
  },
  plugins: [],
};

export default config;
