import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { auditPath } from "../src/audit.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

// 1. Clean config -> PASS (0 hits) + determinism
const clean1 = auditPath(path.join(root, "fixtures/clean-config.json"));
const clean2 = auditPath(path.join(root, "fixtures/clean-config.json"));
assert.deepEqual(clean1, clean2, "Auditor must be deterministic");
assert.equal(clean1.status, "PASS");
assert.equal(clean1.summary.total, 0);
console.log(`PASS clean-config.json -> ${clean1.status} (0 findings)`);

// 2. Legacy config -> FAIL hitting ALL 3 rules
const legacy = auditPath(path.join(root, "fixtures/legacy-config.json"));
assert.equal(legacy.status, "FAIL");
const rules = new Set(legacy.findings.map((f) => f.ruleId));
for (const expected of ["RETIRED_CHAIN_OR_RPC", "DEAD_SUBGRAPH_ENDPOINT", "LEGACY_AUTOMATION_REF"]) {
  assert.ok(rules.has(expected), `Missing expected rule ${expected}`);
}
console.log(`PASS legacy-config.json -> ${legacy.status} (critical=${legacy.summary.critical} high=${legacy.summary.high} rules=${[...rules].sort().join(",")})`);

// 3. Directory scan -> FAIL because legacy-config.json is present
const dirReport = auditPath(path.join(root, "fixtures"));
assert.equal(dirReport.status, "FAIL");
assert.equal(dirReport.filesScanned, 2);
console.log(`PASS fixtures/ dir scan -> ${dirReport.status} (files=${dirReport.filesScanned} findings=${dirReport.summary.total})`);

// 4. Built-in hygiene scan
const forbidden = [
  /gmail\.com/i,
  /linkedin\.com/i,
  /¥99|99元|砖块儿|zhuankuai/i,
  /private[_-]?key\s*=\s*["'][^"']+["']/i,
  /\b(?:minor|under\s*18|未成年|teenager)\b/i
];
function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (entry.isFile()) out.push(full);
  }
  return out;
}
for (const file of walk(root)) {
  if (path.resolve(file) === fileURLToPath(import.meta.url)) continue;
  const text = fs.readFileSync(file, "utf8");
  for (const re of forbidden) {
    assert.ok(!re.test(text), `Hygiene violation (${re}) in ${path.relative(root, file)}`);
  }
}
console.log("PASS hygiene scan -> CLEAN (0 forbidden hits)");
console.log("\nAll 4 sunset auditor validation suites passed (0 dependencies).");
