import { resolve } from "node:path";
import { configDefaults, defineConfig } from "vitest/config";
import type { Reporter } from "vitest/node";

const requireCompleteRun: Reporter = {
  onTestRunEnd(modules) {
    const incomplete: string[] = [];
    for (const file of modules) {
      if (file.project.config.testNamePattern) continue;
      for (const test of file.children.allTests()) {
        const state = test.result().state;
        if (state === "skipped" || state === "pending") {
          const reason = test.options.mode === "todo" ? "todo" : state;
          incomplete.push(`${file.relativeModuleId} > ${test.fullName} (${reason})`);
        }
      }
    }
    if (incomplete.length) {
      throw new Error(`Full validation requires every test to run. Remove skips and complete todo tests:\n${incomplete.join("\n")}`);
    }
  },
};

export default defineConfig({
  test: {
    setupFiles: [resolve(import.meta.dirname, "test/deny-network.ts")],
    exclude: [...configDefaults.exclude, "dist/**", ".cli-test-*/**"],
    allowOnly: false,
    reporters: ["default", requireCompleteRun],
  },
});
