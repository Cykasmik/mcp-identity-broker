// Lint rules that guard the broker's security rules, not just style.
import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/**", "extension/**", "frontend/**"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    rules: {
      // All logging goes through src/log.ts, which redacts secrets.
      "no-console": "error",
      "no-eval": "error",
      "no-new-func": "error",
      "@typescript-eslint/no-explicit-any": "off",
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_", caughtErrors: "none" }],
    },
  },
);
