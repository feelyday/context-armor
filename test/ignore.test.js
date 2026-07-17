import test from "node:test";
import assert from "node:assert/strict";
import { globToRegExp } from "../src/ignore.js";

test("globToRegExp handles recursive and directory-only patterns", () => {
  assert.match("node_modules/", globToRegExp("node_modules/"));
  assert.match("packages/app/node_modules/pkg/index.js", globToRegExp("**/node_modules/**"));
  assert.match(".git/config", globToRegExp("**/.git/**"));
  assert.doesNotMatch("src/git/config.js", globToRegExp("**/.git/**"));
});
