import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `{
  "name": "@acme/billing-sdk",
  "private": true,
  "publishConfig": {
    "registry": "https://npm.acme.internal/",
    "access": "restricted"
  },
  "dependencies": {
    "zod": "3.23.8"
  }
}`;

test("private scoped manifest produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("D001 flags publishConfig with access public", () => {
  const bad = `"publishConfig": {
  "access": "public"
}`;
  assert.equal(hit(bad, "D001"), 1);
  assert.equal(hit(clean(), "D001"), 0);
});

test("D001 flags npm publish --access public", () => {
  assert.equal(hit(`npm publish --access public`, "D001"), 1);
  assert.equal(hit(`npm publish --access restricted`, "D001"), 0);
});

test("D001 ignores restricted access", () => {
  assert.equal(hit(`"publishConfig": { "access": "restricted" }`, "D001"), 0);
});

test("D002 flags scoped registry pointed at public npmjs", () => {
  assert.equal(hit(`@acme:registry=https://registry.npmjs.org/`, "D002"), 1);
  assert.equal(hit(clean(), "D002"), 0);
});

test("D002 ignores a scope pointed at a private registry", () => {
  assert.equal(hit(`@acme:registry=https://npm.acme.internal/`, "D002"), 0);
});

test("D003 flags publishConfig registry at public npm", () => {
  const bad = `"publishConfig": {
  "registry": "https://registry.npmjs.org/"
}`;
  assert.equal(hit(bad, "D003"), 1);
  assert.equal(hit(clean(), "D003"), 0);
});

test("D004 flags always-auth=false", () => {
  assert.equal(hit(`always-auth=false`, "D004"), 1);
  assert.equal(hit(`always-auth=true`, "D004"), 0);
  assert.equal(hit(clean(), "D004"), 0);
});

test("D005 flags wildcard dependency range", () => {
  const bad = `"dependencies": {
  "internal-utils": "*"
}`;
  assert.equal(hit(bad, "D005"), 1);
  assert.equal(hit(clean(), "D005"), 0);
});

test("D005 flags latest dependency range", () => {
  const bad = `"dependencies": {
  "internal-utils": "latest"
}`;
  assert.equal(hit(bad, "D005"), 1);
  assert.equal(hit(clean(), "D005"), 0);
});

test("D005 ignores pinned dependency ranges", () => {
  const ok = `"dependencies": {
  "zod": "3.23.8"
}`;
  assert.equal(hit(ok, "D005"), 0);
});

test("D006 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "D006"), 1);
  assert.equal(hit(clean(), "D006"), 0);
});

test("commented lines stay silent for line rules", () => {
  assert.equal(hit(`# @acme:registry=https://registry.npmjs.org/`, "D002"), 0);
  assert.equal(hit(`// always-auth=false`, "D004"), 0);
});

test("one file can raise several findings", () => {
  const bad = `"publishConfig": {
  "access": "public"
},
always-auth=false,
// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("D001"));
  assert.ok(rules.includes("D004"));
  assert.ok(rules.includes("D006"));
  assert.equal(report.pass, false);
  assert.equal(report.score, 100 - 10 - 5 - 2);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.equal(scoreOf([{ severity: "medium" }, { severity: "low" }]), 93);
  assert.deepEqual(countBySeverity([{ severity: "high" }, { severity: "low" }]), { high: 1, medium: 0, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`always-auth=false`));
  assert.match(text, /D004/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists six rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 6);
  assert.deepEqual(rules.map((r) => r.id), ["D001", "D002", "D003", "D004", "D005", "D006"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
