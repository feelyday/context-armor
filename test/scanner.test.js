import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/scanner.js";

async function fixture() {
  return fs.mkdtemp(path.join(os.tmpdir(), "context-armor-"));
}

test("scan finds secrets, redacts evidence, and ignores dependencies", async (t) => {
  const root = await fixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const fakeKey = `sk-proj-${"A".repeat(40)}`;
  await fs.mkdir(path.join(root, "node_modules"), { recursive: true });
  await fs.writeFile(path.join(root, ".env"), `PASSWORD=not-a-placeholder\nAPI_KEY=${fakeKey}\n`);
  await fs.writeFile(path.join(root, "safe.js"), "export const answer = 42;\n");
  await fs.writeFile(path.join(root, "node_modules", "ignored.js"), fakeKey);

  const result = await scan(root);
  assert.ok(result.findings.some((finding) => finding.ruleId === "FILE_ENV"));
  assert.ok(result.findings.some((finding) => finding.ruleId === "SECRET_OPENAI_KEY"));
  assert.equal(result.findings.filter((finding) => finding.ruleId === "SECRET_OPENAI_KEY").length, 1);
  assert.equal(JSON.stringify(result).includes(fakeKey), false);
  assert.equal(result.findings.find((finding) => finding.evidence)?.evidence.startsWith("[REDACTED"), true);
});

test("scan honors an explicit severity override", async (t) => {
  const root = await fixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.writeFile(path.join(root, "contact.txt"), "person@company.dev\n");
  const result = await scan(root, { severity: { PII_EMAIL: "high" } });
  assert.equal(result.findings[0].severity, "high");
});
