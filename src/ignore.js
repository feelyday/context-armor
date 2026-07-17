import fs from "node:fs/promises";
import path from "node:path";

function normalize(value) {
  return value.split(path.sep).join("/").replace(/^\.\//, "");
}

export function globToRegExp(glob) {
  let source = "";
  const raw = normalize(glob);
  const directoryOnly = raw.endsWith("/");
  const normalized = directoryOnly ? raw.slice(0, -1) : raw;
  for (let index = 0; index < normalized.length; index += 1) {
    const character = normalized[index];
    const next = normalized[index + 1];
    if (character === "*" && next === "*") {
      const after = normalized[index + 2];
      if (after === "/") {
        source += "(?:.*/)?";
        index += 2;
      } else {
        source += ".*";
        index += 1;
      }
    } else if (character === "*") {
      source += "[^/]*";
    } else if (character === "?") {
      source += "[^/]";
    } else if (character === "/") {
      source += "\\/";
    } else {
      source += character.replace(/[|\\{}()[\]^$+?.-]/g, "\\$&");
    }
  }

  const anchored = normalized.startsWith("/");
  const prefix = anchored ? "^" : "(?:^|/)";
  const suffix = directoryOnly ? "(?:/.*)?$" : "(?:$|/.*$)";
  return new RegExp(`${prefix}${source.replace(/^\\\//, "")}${suffix}`);
}

function parseIgnoreLines(contents) {
  return contents
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => ({
      negated: line.startsWith("!"),
      pattern: line.startsWith("!") ? line.slice(1) : line,
    }))
    .filter((entry) => entry.pattern);
}

async function readOptional(file) {
  try {
    return await fs.readFile(file, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") return "";
    throw error;
  }
}

export async function createIgnoreMatcher(root, config) {
  const entries = config.ignore.map((pattern) => ({ pattern, negated: false }));
  const ownIgnore = await readOptional(path.join(root, ".contextarmorignore"));
  entries.push(...parseIgnoreLines(ownIgnore));
  if (config.respectGitignore) {
    const gitIgnore = await readOptional(path.join(root, ".gitignore"));
    entries.push(...parseIgnoreLines(gitIgnore));
  }

  const compiled = entries.map((entry) => ({
    ...entry,
    regex: globToRegExp(entry.pattern),
  }));

  return (relativePath, isDirectory = false) => {
    const candidate = normalize(relativePath) + (isDirectory ? "/" : "");
    let ignored = false;
    for (const entry of compiled) {
      if (entry.regex.test(candidate)) ignored = !entry.negated;
    }
    return ignored;
  };
}

export { normalize, parseIgnoreLines };
