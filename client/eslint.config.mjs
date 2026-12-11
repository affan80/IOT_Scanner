import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  {
    rules: {
      // Correctness rules stay at error severity (do not downgrade):
      // react-hooks/rules-of-hooks is enforced by eslint-config-next.
      //
      // Documented type/pattern debt (tracked follow-up, see docs/INVENTORY.md
      // §3.1): these rules are demoted to warnings so CI stays green while the
      // existing code is migrated gradually. New code should not add warnings.
      "@typescript-eslint/no-explicit-any": "warn",
      "react-hooks/static-components": "warn",
      "react-hooks/set-state-in-effect": "warn",
    },
  },
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
  ]),
]);

export default eslintConfig;
