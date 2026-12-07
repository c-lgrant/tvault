// scripts/bind-link.mjs must derive the same bind token as the Worker, and
// must print the link when node runs it, also from a path with a space.

import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- plain .mjs script without type declarations
import { bindTokenFromSeed } from "../../scripts/bind-link.mjs";
import { bindToken } from "../../src/modules/bindToken.ts";
import { seedDerivedSecrets } from "../../src/adapters/secrets/seedDerived.ts";
import { makeContext } from "../conformance/_harness.ts";

const SCRIPT = join(__dirname, "../../scripts/bind-link.mjs");

describe("bind-link.mjs", () => {
  it("derives the same token as the Worker for the same seed", async () => {
    for (const seed of ["0".repeat(64), "f00d".repeat(16), "a-non-hex-seed"]) {
      const ctx = makeContext({ hmacSecret: new Uint8Array(32), bindToken: "" });
      ctx.secrets = seedDerivedSecrets(seed);
      expect(await bindTokenFromSeed(seed)).toBe(await bindToken(ctx));
    }
  });

  it("prints the bind link when run, also from a path with a space", async () => {
    const seed = "ab".repeat(32);
    const expected = `https://wh.example/bind?token=${await bindTokenFromSeed(seed)}`;
    const dir = mkdtempSync(join(tmpdir(), "bind link "));
    try {
      const copy = join(dir, "bind-link.mjs");
      copyFileSync(SCRIPT, copy);
      for (const path of [SCRIPT, copy]) {
        const out = execFileSync("node", [path, "https://wh.example/"], { input: seed }).toString().trim();
        expect(out).toBe(expected);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
