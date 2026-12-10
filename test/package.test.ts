import { test } from "node:test";
import assert from "node:assert/strict";
import { execSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";

// Consumers install this straight from git, where `files` in package.json
// decides what they get. Anything missing breaks them, not these tests.
test("npm pack includes every source file and export target", () => {
  const out = JSON.parse(execSync("npm pack --dry-run --json", { encoding: "utf8" }));
  const entry = Array.isArray(out) ? out[0] : Object.values(out)[0];
  const packed = new Set((entry as { files: { path: string }[] }).files.map((f) => f.path));

  const needed: string[] = ["package.json", "README.md", "LICENSE"];
  for (const dir of ["src"]) {
    for (const file of readdirSync(dir, { recursive: true, withFileTypes: true })) {
      if (file.isFile()) needed.push(`${file.parentPath}/${file.name}`.replaceAll("\\", "/"));
    }
  }
  const targets = (value: unknown): string[] =>
    typeof value === "string" ? [value] : Object.values(value as object).flatMap(targets);
  const pkg = JSON.parse(readFileSync("package.json", "utf8"));
  needed.push(...targets(pkg.exports).map((path) => path.replace(/^\.\//, "")));

  assert.deepEqual(needed.filter((path) => !packed.has(path)), []);
});
