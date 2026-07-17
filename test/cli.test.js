import test from "node:test";
import assert from "node:assert/strict";
import { parseArgs, shouldFail } from "../src/cli.js";
import { formatSarif } from "../src/reporters.js";

test("CLI parses scan options", () => {
  const parsed = parseArgs([
    "scan",
    "workspace",
    "--format",
    "sarif",
    "--fail-on",
    "medium",
    "--ocr",
  ]);
  assert.equal(parsed.command, "scan");
  assert.equal(parsed.target, "workspace");
  assert.equal(parsed.format, "sarif");
  assert.equal(parsed.failOn, "medium");
  assert.equal(parsed.ocr, true);
});

test("failure threshold compares severity ranks", () => {
  const result = { findings: [{ severity: "medium" }] };
  assert.equal(shouldFail(result, "high"), false);
  assert.equal(shouldFail(result, "medium"), true);
  assert.equal(shouldFail(result, "none"), false);
});

test("SARIF output is valid JSON and contains redacted finding metadata", () => {
  const result = {
    tool: { name: "context-armor", version: "0.1.0" },
    root: "/tmp/project",
    scannedAt: "2026-07-18T00:00:00.000Z",
    warnings: [],
    findings: [
      {
        ruleId: "SECRET_TEST",
        title: "Synthetic secret",
        severity: "high",
        message: "A synthetic secret was found.",
        fingerprint: "abc123",
        path: "config.txt",
        line: 2,
        column: 4,
        kind: "content",
        tags: ["secret"],
      },
    ],
  };
  const sarif = JSON.parse(formatSarif(result));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results[0].ruleId, "SECRET_TEST");
});
