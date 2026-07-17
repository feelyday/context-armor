import path from "node:path";

const colors = {
  critical: "\u001b[31;1m",
  high: "\u001b[31m",
  medium: "\u001b[33m",
  low: "\u001b[36m",
  dim: "\u001b[2m",
  reset: "\u001b[0m",
};

function colorize(value, color, enabled) {
  return enabled ? `${colors[color]}${value}${colors.reset}` : value;
}

export function formatPretty(result, options = {}) {
  const useColor = options.color ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  const lines = [];
  lines.push(
    `Context Armor scanned ${result.files.discovered} files in ${result.durationMs}ms`,
  );
  lines.push("");

  if (result.findings.length === 0) {
    lines.push(colorize("No sensitive findings detected.", "low", useColor));
  } else {
    for (const finding of result.findings) {
      const severity = finding.severity.toUpperCase().padEnd(8);
      const location =
        finding.kind === "content"
          ? `${finding.path}:${finding.line}:${finding.column}`
          : finding.path;
      lines.push(
        `${colorize(severity, finding.severity, useColor)} ${location} ${colorize(
          finding.ruleId,
          "dim",
          useColor,
        )}`,
      );
      lines.push(`         ${finding.message}`);
    }
  }

  const counts = result.summary.bySeverity;
  lines.push("");
  lines.push(
    [
      colorize(`${counts.critical || 0} critical`, "critical", useColor),
      colorize(`${counts.high || 0} high`, "high", useColor),
      colorize(`${counts.medium || 0} medium`, "medium", useColor),
      colorize(`${counts.low || 0} low`, "low", useColor),
    ].join(" · "),
  );
  if (result.suppressed) lines.push(`${result.suppressed} baseline findings suppressed`);
  if (result.warnings.length) lines.push(`${result.warnings.length} scan warnings`);
  if (result.files.skipped) lines.push(`${result.files.skipped} files skipped or uninspected`);
  return `${lines.join("\n")}\n`;
}

export function formatJson(result) {
  return `${JSON.stringify(result, null, 2)}\n`;
}

function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function formatSarif(result) {
  const ruleMap = new Map();
  for (const finding of result.findings) {
    if (!ruleMap.has(finding.ruleId)) {
      ruleMap.set(finding.ruleId, {
        id: finding.ruleId,
        name: finding.title.replace(/\s+/g, ""),
        shortDescription: { text: finding.title },
        fullDescription: { text: finding.message },
        defaultConfiguration: { level: sarifLevel(finding.severity) },
        properties: {
          precision: "high",
          securitySeverity:
            finding.severity === "critical"
              ? "9.0"
              : finding.severity === "high"
                ? "7.0"
                : finding.severity === "medium"
                  ? "4.0"
                  : "1.0",
          tags: ["security", "privacy", ...finding.tags],
        },
      });
    }
  }

  const sarif = {
    version: "2.1.0",
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: result.tool.name,
            semanticVersion: result.tool.version,
            informationUri: "https://github.com/feelyday/context-armor",
            rules: [...ruleMap.values()],
          },
        },
        originalUriBaseIds: {
          "%SRCROOT%": {
            uri: `file://${result.root.split(path.sep).map(encodeURIComponent).join("/")}/`,
          },
        },
        results: result.findings.map((finding) => ({
          ruleId: finding.ruleId,
          level: sarifLevel(finding.severity),
          message: { text: finding.message },
          partialFingerprints: {
            contextArmorFingerprint: finding.fingerprint,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: finding.path.split("/").map(encodeURIComponent).join("/"),
                  uriBaseId: "%SRCROOT%",
                },
                region: {
                  startLine: finding.line,
                  startColumn: finding.column,
                },
              },
            },
          ],
          properties: { severity: finding.severity, kind: finding.kind },
        })),
        invocations: [
          {
            executionSuccessful: result.warnings.length === 0,
            endTimeUtc: result.scannedAt,
          },
        ],
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}
