import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { loadConfig } from "./config.js";
import { extractDocument, isDocumentExtension } from "./documents.js";
import { createIgnoreMatcher, normalize } from "./ignore.js";
import { clonePattern, contentRules, filenameRules, severityRank } from "./rules.js";

const TEXT_EXTENSIONS = new Set([
  "",
  ".c",
  ".cc",
  ".cfg",
  ".conf",
  ".cpp",
  ".cs",
  ".css",
  ".csv",
  ".env",
  ".go",
  ".h",
  ".hpp",
  ".html",
  ".ini",
  ".java",
  ".js",
  ".json",
  ".jsx",
  ".kt",
  ".log",
  ".md",
  ".mjs",
  ".php",
  ".properties",
  ".py",
  ".rb",
  ".rs",
  ".sh",
  ".sql",
  ".svelte",
  ".swift",
  ".toml",
  ".ts",
  ".tsx",
  ".txt",
  ".vue",
  ".xml",
  ".yaml",
  ".yml",
  ".zsh",
]);

function fingerprint(ruleId, relativePath, rawValue) {
  return crypto
    .createHash("sha256")
    .update(`${ruleId}\0${relativePath}\0${rawValue}`)
    .digest("hex")
    .slice(0, 24);
}

function lineAndColumn(text, offset) {
  const before = text.slice(0, offset);
  const lines = before.split("\n");
  return { line: lines.length, column: lines.at(-1).length + 1 };
}

function redactedEvidence(value) {
  const length = [...String(value)].length;
  return `[REDACTED ${length} chars]`;
}

function makeFinding(rule, relativePath, rawValue = "", location = {}) {
  return {
    ruleId: rule.id,
    title: rule.title,
    severity: rule.severity,
    kind: rule.id.startsWith("FILE_") ? "file" : "content",
    path: relativePath,
    line: location.line ?? 1,
    column: location.column ?? 1,
    message: rule.description,
    evidence: rawValue ? redactedEvidence(rawValue) : undefined,
    fingerprint: fingerprint(rule.id, relativePath, rawValue),
    tags: rule.tags || [],
  };
}

function ruleWithConfig(rule, config) {
  const severity = config.severity[rule.id] || rule.severity;
  return severity === rule.severity ? rule : { ...rule, severity };
}

function scanText(text, relativePath, config) {
  const findings = [];
  for (const baseRule of contentRules) {
    if (config.disabledRules.includes(baseRule.id)) continue;
    const rule = ruleWithConfig(baseRule, config);
    const pattern = clonePattern(rule.pattern);
    let match;
    while ((match = pattern.exec(text)) !== null) {
      const value = match[rule.capture || 0] || match[0];
      if (!rule.validate || rule.validate(value, match)) {
        const valueOffset =
          (rule.capture || 0) > 0 ? match.index + match[0].indexOf(value) : match.index;
        findings.push(
          makeFinding(rule, relativePath, value, lineAndColumn(text, valueOffset)),
        );
      }
      if (match[0].length === 0) pattern.lastIndex += 1;
    }
  }
  return findings;
}

function looksBinary(buffer) {
  const sample = buffer.subarray(0, Math.min(buffer.length, 8_192));
  let suspicious = 0;
  for (const byte of sample) {
    if (byte === 0) return true;
    if (byte < 7 || (byte > 14 && byte < 32)) suspicious += 1;
  }
  return sample.length > 0 && suspicious / sample.length > 0.1;
}

async function collectFiles(root, config, ignored) {
  const files = [];
  const warnings = [];
  const stack = [root];
  while (stack.length > 0 && files.length < config.maxFiles) {
    const directory = stack.pop();
    let entries;
    try {
      entries = await fs.readdir(directory, { withFileTypes: true });
    } catch (error) {
      warnings.push({ path: normalize(path.relative(root, directory)), message: error.message });
      continue;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (!config.includeHidden && entry.name.startsWith(".")) continue;
      const absolute = path.join(directory, entry.name);
      const relative = normalize(path.relative(root, absolute));
      if (entry.isSymbolicLink()) continue;
      if (ignored(relative, entry.isDirectory())) continue;
      if (entry.isDirectory()) stack.push(absolute);
      else if (entry.isFile()) files.push({ absolute, relative });
      if (files.length >= config.maxFiles) break;
    }
  }
  if (files.length >= config.maxFiles) {
    warnings.push({
      path: ".",
      message: `Stopped after maxFiles=${config.maxFiles}. Results may be incomplete.`,
    });
  }
  return { files, warnings };
}

async function scanFile(file, config) {
  const findings = [];
  for (const baseRule of filenameRules) {
    if (config.disabledRules.includes(baseRule.id)) continue;
    const rule = ruleWithConfig(baseRule, config);
    if (rule.pattern.test(file.relative)) findings.push(makeFinding(rule, file.relative));
  }

  let stats;
  try {
    stats = await fs.stat(file.absolute);
  } catch (error) {
    return { findings, warning: { path: file.relative, message: error.message } };
  }
  if (stats.size > config.maxFileSize) {
    return {
      findings,
      skipped: { path: file.relative, reason: "max-file-size", size: stats.size },
    };
  }

  const extension = path.extname(file.absolute).toLowerCase();
  if (config.documents && isDocumentExtension(extension)) {
    const document = await extractDocument(file.absolute, config);
    if (document?.inspected) findings.push(...scanText(document.text, file.relative, config));
    if (document && !document.inspected) {
      return {
        findings,
        inspected: false,
        skipped: {
          path: file.relative,
          reason: `document-uninspected:${document.extractor}`,
          size: stats.size,
        },
      };
    }
    return { findings, inspected: document?.inspected ?? false };
  }

  if (!TEXT_EXTENSIONS.has(extension)) return { findings, inspected: false };
  let buffer;
  try {
    buffer = await fs.readFile(file.absolute);
  } catch (error) {
    return { findings, warning: { path: file.relative, message: error.message } };
  }
  if (looksBinary(buffer)) return { findings, inspected: false };
  findings.push(...scanText(buffer.toString("utf8"), file.relative, config));
  return { findings, inspected: true };
}

function summarize(findings) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byRule = {};
  for (const finding of findings) {
    bySeverity[finding.severity] = (bySeverity[finding.severity] || 0) + 1;
    byRule[finding.ruleId] = (byRule[finding.ruleId] || 0) + 1;
  }
  return { total: findings.length, bySeverity, byRule };
}

export async function scan(target = ".", options = {}) {
  const root = path.resolve(target);
  const rootStats = await fs.stat(root);
  if (!rootStats.isDirectory()) throw new Error(`Scan target is not a directory: ${root}`);
  const { config: fileConfig, configPath } = await loadConfig(root, options.configPath);
  const providedOptions = Object.fromEntries(
    Object.entries(options).filter(([, value]) => value !== undefined),
  );
  const config = {
    ...fileConfig,
    ...providedOptions,
    ignore: providedOptions.ignore
      ? [...fileConfig.ignore, ...providedOptions.ignore]
      : fileConfig.ignore,
    severity: { ...fileConfig.severity, ...(providedOptions.severity || {}) },
  };
  delete config.configPath;

  const ignored = await createIgnoreMatcher(root, config);
  const started = Date.now();
  const { files, warnings } = await collectFiles(root, config, ignored);
  const findings = [];
  const skipped = [];
  let inspectedFiles = 0;

  const concurrency = Math.max(1, Math.min(Number(options.concurrency) || 8, 32));
  let cursor = 0;
  async function worker() {
    while (cursor < files.length) {
      const file = files[cursor];
      cursor += 1;
      const result = await scanFile(file, config);
      findings.push(...result.findings);
      if (result.warning) warnings.push(result.warning);
      if (result.skipped) skipped.push(result.skipped);
      if (result.inspected) inspectedFiles += 1;
    }
  }
  await Promise.all(Array.from({ length: concurrency }, () => worker()));

  findings.sort(
    (a, b) =>
      severityRank[a.severity] - severityRank[b.severity] ||
      a.path.localeCompare(b.path) ||
      a.line - b.line ||
      a.ruleId.localeCompare(b.ruleId),
  );

  return {
    schemaVersion: "1.0",
    tool: { name: "context-armor", version: options.toolVersion || "0.1.0" },
    root,
    configPath,
    policy: { failOn: config.failOn },
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    files: {
      discovered: files.length,
      inspected: inspectedFiles,
      skipped: skipped.length,
    },
    findings,
    summary: summarize(findings),
    warnings,
    skipped,
  };
}

export { scanText, summarize };
