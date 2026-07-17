import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { extractOfficeText, readZipEntries } from "../src/documents.js";
import { scan } from "../src/scanner.js";

function storedZip(name, contents) {
  const nameBuffer = Buffer.from(name);
  const data = Buffer.from(contents);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(0, 8);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(nameBuffer.length, 26);

  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(0, 10);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(nameBuffer.length, 28);
  central.writeUInt32LE(0, 42);

  const centralOffset = local.length + nameBuffer.length + data.length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(central.length + nameBuffer.length, 12);
  eocd.writeUInt32LE(centralOffset, 16);
  return Buffer.concat([local, nameBuffer, data, central, nameBuffer, eocd]);
}

test("zero-dependency ZIP reader extracts Office XML", async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "context-armor-office-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const file = path.join(root, "sample.docx");
  const xml = "<w:document><w:p><w:r><w:t>owner@company.dev</w:t></w:r></w:p></w:document>";
  const zip = storedZip("word/document.xml", xml);
  await fs.writeFile(file, zip);

  assert.equal(readZipEntries(zip)[0].name, "word/document.xml");
  assert.match(await extractOfficeText(file, 1024 * 1024), /owner@company\.dev/);
  const result = await scan(root);
  assert.ok(result.findings.some((finding) => finding.ruleId === "PII_EMAIL"));
});
