import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  protectedPathsFromFindings,
  writeProtectionPolicies,
} from "../src/policy.js";

test("protection policies preserve existing ignores and merge Claude settings", async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "context-armor-policy-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.mkdir(path.join(root, ".claude"));
  await fs.writeFile(path.join(root, ".cursorignore"), "existing-cache/\n");
  await fs.writeFile(
    path.join(root, ".claude", "settings.local.json"),
    JSON.stringify({ permissions: { deny: ["Bash(rm:*)"] } }),
  );

  const findings = [
    { path: ".env", severity: "critical" },
    { path: "private/contract.pdf", severity: "high" },
    { path: "README.md", severity: "low" },
  ];
  const protectedPaths = protectedPathsFromFindings(findings, "high");
  await writeProtectionPolicies(root, protectedPaths);

  const cursorIgnore = await fs.readFile(path.join(root, ".cursorignore"), "utf8");
  const claude = JSON.parse(
    await fs.readFile(path.join(root, ".claude", "settings.local.json"), "utf8"),
  );
  assert.match(cursorIgnore, /existing-cache\//);
  assert.match(cursorIgnore, /\.env/);
  assert.doesNotMatch(cursorIgnore, /README\.md/);
  assert.ok(claude.permissions.deny.includes("Bash(rm:*)"));
  assert.ok(claude.permissions.deny.includes("Read(.env)"));
  assert.ok(claude.permissions.deny.includes("Edit(private/contract.pdf)"));
});
