import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/scanner.js";

async function fixture() {
  return fs.mkdtemp(path.join(os.tmpdir(), "context-armor-"));
}

function mod97ForIban(value) {
  let carry = 0;
  for (const character of value) {
    if (character >= "0" && character <= "9") {
      carry = (carry * 10 + character.charCodeAt(0) - 48) % 97;
      continue;
    }
    const numericValue = character.charCodeAt(0) - 55;
    for (const digit of String(numericValue)) {
      carry = (carry * 10 + digit.charCodeAt(0) - 48) % 97;
    }
  }
  return carry;
}

function makeSyntheticIban(countryCode, bban) {
  const checkInput = `${bban}${countryCode.toUpperCase()}00`;
  const checkDigits = String(98 - mod97ForIban(checkInput)).padStart(2, "0");
  return `${countryCode.toUpperCase()}${checkDigits}${bban}`;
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

test("scan reports only fully validated IBANs and redacts the raw value", async (t) => {
  const root = await fixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const validIban = makeSyntheticIban("GB", "TEST00000000000000");
  const invalidChecksum = `${validIban.slice(0, -1)}${(Number(validIban.at(-1)) + 1) % 10}`;
  await fs.writeFile(
    path.join(root, "invoice.txt"),
    [
      `payee account: ${validIban}`,
      `looks like one but checksum fails: ${invalidChecksum}`,
      "unsupported country code: ZZ33 BUKB 2020 1555 5555 55",
      "random order id: AA00 ABCD EFGH IJKL MNOP QR",
    ].join("\n"),
  );

  const result = await scan(root);
  const findings = result.findings.filter((finding) => finding.ruleId === "PII_IBAN");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "high");
  assert.equal(findings[0].message.includes("IBAN"), true);
  assert.equal(JSON.stringify(result).includes(validIban), false);
  assert.equal(findings[0].evidence.startsWith("[REDACTED"), true);
});
