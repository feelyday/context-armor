import fs from "node:fs/promises";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { parseSize } from "./config.js";
import { protectedPathsFromFindings, writeProtectionPolicies } from "./policy.js";
import { formatJson, formatPretty, formatSarif } from "./reporters.js";
import { scan, summarize } from "./scanner.js";
import { severityRank } from "./rules.js";

const packageJson = JSON.parse(
  await fs.readFile(new URL("../package.json", import.meta.url), "utf8"),
);

const HELP = `Context Armor ${packageJson.version}
Local-first preflight scanning before AI agents read your workspace.

Usage:
  context-armor scan [path] [options]
  context-armor protect [path] [options]
  context-armor init [path]
  context-armor doctor

Scan options:
  --format <pretty|json|sarif>  Output format (default: pretty)
  --output <file>               Write the report to a file
  --fail-on <level|none>        Exit 1 at critical, high, medium, or low
  --max-file-size <size>        Per-file limit, e.g. 8mb
  --max-files <count>           Stop after this many discovered files
  --config <file>               Use an explicit JSON config
  --baseline <file>             Suppress matching fingerprints
  --write-baseline <file>       Save current fingerprints as a baseline
  --ocr                         Scan images with local Tesseract
  --ocr-languages <value>       Tesseract languages (default: eng+kor)
  --no-documents                Do not extract Office/PDF documents
  --no-gitignore                Do not respect .gitignore
  --no-hidden                   Skip hidden files
  --no-color                    Disable ANSI colors
  --quiet                       Print only errors
  -h, --help                    Show help
  -v, --version                 Show version

Examples:
  npx context-armor scan .
  npx context-armor scan . --format sarif --output results.sarif
  npx context-armor protect . --fail-on critical
`;

function readValue(args, index, flag) {
  if (index + 1 >= args.length) throw new Error(`${flag} requires a value`);
  return args[index + 1];
}

function parseArgs(args) {
  const parsed = {
    command: "scan",
    target: ".",
    format: "pretty",
    color: undefined,
  };
  let index = 0;
  if (args[index] && !args[index].startsWith("-")) {
    parsed.command = args[index];
    index += 1;
  }
  if (["scan", "protect", "init"].includes(parsed.command) && args[index] && !args[index].startsWith("-")) {
    parsed.target = args[index];
    index += 1;
  }

  while (index < args.length) {
    const flag = args[index];
    if (flag === "-h" || flag === "--help") parsed.help = true;
    else if (flag === "-v" || flag === "--version") parsed.version = true;
    else if (flag === "--ocr") parsed.ocr = true;
    else if (flag === "--no-documents") parsed.documents = false;
    else if (flag === "--no-gitignore") parsed.respectGitignore = false;
    else if (flag === "--no-hidden") parsed.includeHidden = false;
    else if (flag === "--no-color") parsed.color = false;
    else if (flag === "--quiet") parsed.quiet = true;
    else if (flag === "--format") {
      parsed.format = readValue(args, index, flag);
      index += 1;
    } else if (flag === "--output") {
      parsed.output = readValue(args, index, flag);
      index += 1;
    } else if (flag === "--fail-on") {
      parsed.failOn = readValue(args, index, flag);
      index += 1;
    } else if (flag === "--max-file-size") {
      parsed.maxFileSize = parseSize(readValue(args, index, flag));
      index += 1;
    } else if (flag === "--max-files") {
      parsed.maxFiles = Number(readValue(args, index, flag));
      index += 1;
    } else if (flag === "--config") {
      parsed.configPath = readValue(args, index, flag);
      index += 1;
    } else if (flag === "--baseline") {
      parsed.baseline = readValue(args, index, flag);
      index += 1;
    } else if (flag === "--write-baseline") {
      parsed.writeBaseline = readValue(args, index, flag);
      index += 1;
    } else if (flag === "--ocr-languages") {
      parsed.ocrLanguages = readValue(args, index, flag);
      index += 1;
    } else {
      throw new Error(`Unknown option: ${flag}`);
    }
    index += 1;
  }
  return parsed;
}

async function loadBaseline(file) {
  if (!file) return new Set();
  const value = JSON.parse(await fs.readFile(path.resolve(file), "utf8"));
  const fingerprints = Array.isArray(value) ? value : value.fingerprints;
  if (!Array.isArray(fingerprints)) throw new Error(`Invalid baseline file: ${file}`);
  return new Set(fingerprints);
}

async function applyBaseline(result, baselineFile) {
  const fingerprints = await loadBaseline(baselineFile);
  if (!fingerprints.size) return result;
  const original = result.findings.length;
  result.findings = result.findings.filter(
    (finding) => !fingerprints.has(finding.fingerprint),
  );
  result.suppressed = original - result.findings.length;
  result.summary = summarize(result.findings);
  return result;
}

async function writeBaseline(file, result) {
  const value = {
    schemaVersion: "1.0",
    generatedAt: new Date().toISOString(),
    fingerprints: result.findings.map((finding) => finding.fingerprint).sort(),
  };
  await fs.writeFile(path.resolve(file), `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

function shouldFail(result, failOn) {
  if (!failOn || failOn === "none") return false;
  if (!(failOn in severityRank)) throw new Error(`Invalid --fail-on level: ${failOn}`);
  return result.findings.some(
    (finding) => severityRank[finding.severity] <= severityRank[failOn],
  );
}

async function initProject(target) {
  const root = path.resolve(target);
  await fs.mkdir(root, { recursive: true });
  const files = {
    "context-armor.config.json": `${JSON.stringify(
      {
        failOn: "high",
        maxFileSize: "8mb",
        documents: true,
        ocr: false,
        respectGitignore: true,
        ignore: ["fixtures/public/**"],
        disabledRules: [],
        severity: {},
      },
      null,
      2,
    )}\n`,
    ".contextarmorignore":
      "# Context Armor-only exclusions\n# Add generated fixtures or intentionally public data here.\n",
    ".github/workflows/context-armor.yml": `name: Context Armor
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: feelyday/context-armor@v0
        with:
          path: .
          fail_on: high
          output: context-armor-results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: context-armor-results.sarif
`,
  };
  const created = [];
  for (const [relative, contents] of Object.entries(files)) {
    const file = path.join(root, relative);
    await fs.mkdir(path.dirname(file), { recursive: true });
    try {
      await fs.writeFile(file, contents, { encoding: "utf8", flag: "wx" });
      created.push(relative);
    } catch (error) {
      if (error?.code !== "EEXIST") throw error;
    }
  }
  return created;
}

function commandAvailable(command, args = ["--version"]) {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 5_000 });
  return {
    available: !result.error && result.status === 0,
    version: (result.stdout || result.stderr || "").trim().split("\n")[0],
  };
}

function formatResult(result, format, color) {
  if (format === "pretty") return formatPretty(result, { color });
  if (format === "json") return formatJson(result);
  if (format === "sarif") return formatSarif(result);
  throw new Error(`Unknown format: ${format}`);
}

export async function runCli(args) {
  const parsed = parseArgs(args);
  if (parsed.version) {
    process.stdout.write(`${packageJson.version}\n`);
    return;
  }
  if (parsed.help || parsed.command === "help") {
    process.stdout.write(HELP);
    return;
  }
  if (parsed.command === "doctor") {
    const checks = [
      ["Node.js", { available: Number(process.versions.node.split(".")[0]) >= 20, version: process.version }],
      ["pdftotext", commandAvailable("pdftotext")],
      ["Tesseract (optional)", commandAvailable("tesseract")],
      ["Git", commandAvailable("git")],
    ];
    for (const [name, result] of checks) {
      process.stdout.write(`${result.available ? "✓" : "○"} ${name}${result.version ? ` — ${result.version}` : ""}\n`);
    }
    return;
  }
  if (parsed.command === "init") {
    const created = await initProject(parsed.target);
    process.stdout.write(
      created.length
        ? `Created ${created.join(", ")}\n`
        : "Context Armor is already initialized; no files changed.\n",
    );
    return;
  }
  if (!["scan", "protect"].includes(parsed.command)) {
    throw new Error(`Unknown command: ${parsed.command}`);
  }

  let result = await scan(parsed.target, {
    configPath: parsed.configPath,
    failOn: parsed.failOn,
    maxFileSize: parsed.maxFileSize,
    maxFiles: parsed.maxFiles,
    ocr: parsed.ocr,
    ocrLanguages: parsed.ocrLanguages,
    documents: parsed.documents,
    respectGitignore: parsed.respectGitignore,
    includeHidden: parsed.includeHidden,
    toolVersion: packageJson.version,
  });
  result = await applyBaseline(result, parsed.baseline);
  if (parsed.writeBaseline) await writeBaseline(parsed.writeBaseline, result);

  if (parsed.command === "protect") {
    const paths = protectedPathsFromFindings(result.findings, parsed.failOn || "high");
    const files = await writeProtectionPolicies(path.resolve(parsed.target), paths);
    result.protection = { paths: paths.length, files };
  }

  const output = formatResult(result, parsed.format, parsed.color);
  if (parsed.output) await fs.writeFile(path.resolve(parsed.output), output, "utf8");
  else if (!parsed.quiet) process.stdout.write(output);

  const effectiveFailOn = parsed.failOn || result.policy?.failOn || "high";
  if (shouldFail(result, effectiveFailOn)) process.exitCode = 1;
}

export { applyBaseline, initProject, parseArgs, shouldFail };
