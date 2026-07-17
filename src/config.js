import fs from "node:fs/promises";
import path from "node:path";

export const defaultConfig = Object.freeze({
  failOn: "high",
  maxFileSize: 8 * 1024 * 1024,
  maxFiles: 100_000,
  documents: true,
  ocr: false,
  respectGitignore: true,
  includeHidden: true,
  ignore: [
    "**/.git/**",
    "**/node_modules/**",
    "**/vendor/**",
    "**/.next/**",
    "**/dist/**",
    "**/build/**",
    "**/coverage/**",
    "**/.context-armor/**",
  ],
  disabledRules: [],
  severity: {},
});

function parseSize(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  const match = String(value).trim().match(/^(\d+(?:\.\d+)?)\s*(b|kb|kib|mb|mib|gb|gib)?$/i);
  if (!match) throw new Error(`Invalid size: ${value}`);
  const units = {
    b: 1,
    kb: 1000,
    kib: 1024,
    mb: 1000 ** 2,
    mib: 1024 ** 2,
    gb: 1000 ** 3,
    gib: 1024 ** 3,
  };
  return Math.floor(Number(match[1]) * (units[(match[2] || "b").toLowerCase()] || 1));
}

export async function loadConfig(root, explicitPath) {
  const candidates = explicitPath
    ? [path.resolve(explicitPath)]
    : [
        path.join(root, "context-armor.config.json"),
        path.join(root, ".contextarmorrc.json"),
      ];

  let userConfig = {};
  let configPath = null;
  for (const candidate of candidates) {
    try {
      userConfig = JSON.parse(await fs.readFile(candidate, "utf8"));
      configPath = candidate;
      break;
    } catch (error) {
      if (error?.code === "ENOENT") continue;
      if (error instanceof SyntaxError) {
        throw new Error(`Invalid JSON in ${candidate}: ${error.message}`);
      }
      throw error;
    }
  }

  const config = {
    ...defaultConfig,
    ...userConfig,
    ignore: [...defaultConfig.ignore, ...(userConfig.ignore || [])],
    disabledRules: [...(userConfig.disabledRules || [])],
    severity: { ...(userConfig.severity || {}) },
  };
  config.maxFileSize = parseSize(config.maxFileSize);

  return { config, configPath };
}

export { parseSize };
