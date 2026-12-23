// Zero-dependency retired chain/RPC, dead subgraph & legacy Defender auditor.
// Pure Node.js >= 22 built-ins only. Read-only, deterministic, no network calls.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REGISTRY_PATH = path.resolve(__dirname, "../data/retired-registry.json");
const SCAN_EXTS = new Set([".json", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".yml", ".yaml", ".toml", ".env"]);
const IGNORED_DIRS = new Set([".git", "node_modules", "dist", "build", "coverage"]);

export function loadRegistry(customPath = REGISTRY_PATH) {
  return JSON.parse(fs.readFileSync(customPath, "utf8"));
}

function scanJsonChainIds(obj, prefix, chainMap, file, findings) {
  if (!obj || typeof obj !== "object") return;
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => scanJsonChainIds(item, `${prefix}[${idx}]`, chainMap, file, findings));
    return;
  }
  for (const [k, v] of Object.entries(obj)) {
    const loc = prefix ? `${prefix}.${k}` : k;
    if (/^(?:chainId|chain_id|networkId)$/i.test(k) && (typeof v === "number" || (typeof v === "string" && /^\d+$/.test(v)))) {
      const id = Number(v);
      const hit = chainMap.get(id);
      if (hit) {
        findings.push({
          file,
          line: 1,
          severity: "CRITICAL",
          ruleId: "RETIRED_CHAIN_OR_RPC",
          evidence: `${loc}=${id} (${hit.name})`,
          fix: hit.replacement
        });
      }
    }
    scanJsonChainIds(v, loc, chainMap, file, findings);
  }
}

export function auditText(text, fileLabel, registry = loadRegistry()) {
  const findings = [];
  const chainMap = new Map(registry.retiredChains.map((c) => [c.chainId, c]));

  // Structured chainId lookup for JSON configs
  if (fileLabel.endsWith(".json")) {
    try {
      const parsed = JSON.parse(text);
      scanJsonChainIds(parsed, "", chainMap, fileLabel, findings);
    } catch {
      // Fall through to line-by-line scan for JSONC / malformed snippets
    }
  }

  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const lower = line.toLowerCase();

    // Rule 1: retired RPC hosts
    for (const rpc of registry.retiredRpcSubstrings) {
      if (lower.includes(rpc.match.toLowerCase())) {
        findings.push({
          file: fileLabel,
          line: i + 1,
          severity: "CRITICAL",
          ruleId: "RETIRED_CHAIN_OR_RPC",
          evidence: `${rpc.label}: ${line.trim().slice(0, 120)}`,
          fix: rpc.replacement
        });
      }
    }

    // Rule 1b: chainId assignments in JS/TS/YAML files
    if (!fileLabel.endsWith(".json")) {
      for (const m of line.matchAll(/\b(?:chainId|chain_id|networkId)\s*[:=]\s*["']?(\d{1,6})["']?/gi)) {
        const hit = chainMap.get(Number(m[1]));
        if (hit) {
          findings.push({
            file: fileLabel,
            line: i + 1,
            severity: "CRITICAL",
            ruleId: "RETIRED_CHAIN_OR_RPC",
            evidence: `${m[0]} (${hit.name})`,
            fix: hit.replacement
          });
        }
      }
    }

    // Rule 2: dead subgraph endpoints
    for (const sg of registry.deadSubgraphPatterns) {
      if (lower.includes(sg.match.toLowerCase())) {
        findings.push({
          file: fileLabel,
          line: i + 1,
          severity: "HIGH",
          ruleId: "DEAD_SUBGRAPH_ENDPOINT",
          evidence: `${sg.label}: ${line.trim().slice(0, 120)}`,
          fix: sg.replacement
        });
      }
    }

    // Rule 3: legacy OpenZeppelin Defender references
    for (const ref of registry.legacyAutomationRefs) {
      if (lower.includes(ref.match.toLowerCase())) {
        findings.push({
          file: fileLabel,
          line: i + 1,
          severity: "HIGH",
          ruleId: "LEGACY_AUTOMATION_REF",
          evidence: `${ref.label}: ${line.trim().slice(0, 120)}`,
          fix: ref.replacement
        });
      }
    }
  }

  return findings;
}

function collectFiles(targetPath, out = []) {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(targetPath, entry.name);
    if (entry.isDirectory()) collectFiles(full, out);
    else if (entry.isFile() && SCAN_EXTS.has(path.extname(entry.name))) out.push(full);
  }
  return out.sort();
}

export function auditPath(targetPath, registry = loadRegistry()) {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);
  const baseDir = stat.isDirectory() ? resolved : path.dirname(resolved);
  const files = collectFiles(resolved);
  const findings = [];

  for (const file of files) {
    const rel = path.relative(baseDir, file).replaceAll(path.sep, "/");
    findings.push(...auditText(fs.readFileSync(file, "utf8"), rel, registry));
  }

  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.file.localeCompare(b.file) || a.line - b.line || a.ruleId.localeCompare(b.ruleId));

  const summary = {
    critical: findings.filter((f) => f.severity === "CRITICAL").length,
    high: findings.filter((f) => f.severity === "HIGH").length,
    total: findings.length
  };

  return {
    tool: "sunset-rpc-subgraph-auditor",
    version: "0.1.0",
    target: path.basename(resolved),
    filesScanned: files.length,
    status: findings.length === 0 ? "PASS" : "FAIL",
    summary,
    findings
  };
}

// CLI: node src/audit.mjs <file-or-dir>
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const target = process.argv[2] || ".";
  const report = auditPath(target);
  console.log(JSON.stringify(report, null, 2));
  process.exit(report.status === "PASS" ? 0 : 1);
}
