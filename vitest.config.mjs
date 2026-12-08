import { fileURLToPath } from "node:url";

/** @type {import("vitest/config").UserConfig} */
const config = {
  resolve: { alias: { "@": fileURLToPath(new URL("./", import.meta.url)) } },
  test: {
    include: ["lib/**/*.test.ts", "app/**/*.test.ts"],
    coverage: {
      provider: "v8",
      // The inspection core is where correctness and SSRF policy live; UI
      // components are covered by the Playwright suite instead.
      include: ["lib/**/*.ts", "app/api/**/*.ts", "proxy.ts"],
      exclude: ["**/*.test.ts", "lib/version.ts"],
      reporter: ["text-summary", "text"],
      // Set just below the measured baseline (2026-11-20: 88.8 / 83.6 / 89.3 / 92.3)
      // so coverage cannot erode silently; raise them as coverage grows.
      thresholds: { statements: 85, branches: 80, functions: 85, lines: 90 },
    },
  },
};

export default config;
