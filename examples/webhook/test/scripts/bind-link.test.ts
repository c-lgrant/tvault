// scripts/bind-link.mjs must derive the same bind token as the Worker.

import { describe, expect, it } from "vitest";
// @ts-expect-error -- plain .mjs script without type declarations
import { bindTokenFromSeed } from "../../scripts/bind-link.mjs";
import { bindToken } from "../../src/modules/bindToken.ts";
import { seedDerivedSecrets } from "../../src/adapters/secrets/seedDerived.ts";
import { makeContext } from "../conformance/_harness.ts";

describe("bind-link.mjs", () => {
  it("derives the same token as the Worker for the same seed", async () => {
    for (const seed of ["0".repeat(64), "f00d".repeat(16), "a-non-hex-seed"]) {
      const ctx = makeContext({ hmacSecret: new Uint8Array(32), bindToken: "" });
      ctx.secrets = seedDerivedSecrets(seed);
      expect(await bindTokenFromSeed(seed)).toBe(await bindToken(ctx));
    }
  });
});
