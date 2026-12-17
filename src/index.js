// Audit npm manifests and .npmrc text for dependency-confusion shapes:
//   - publishConfig + access public, or `npm publish --access public`
//   - a scoped registry (@scope:registry) pointed at the public npm registry
//   - publishConfig registry pointed at registry.npmjs.org / yarnpkg.com
//   - always-auth=false in .npmrc
//   - wildcard / latest version ranges inside dependencies
//   - self-declared examples/fixtures
//
// Line-scoped regexes over text — nothing runs, no registry is queried, no
// package is installed. A clean report means "no obvious confusion shape",
// not "the package cannot be confused".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const lineOf = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) =>
  /^\s*(#|\/\/|\/\*|\*)/.test(line) || /depconfcheck:ignore/i.test(line);
const filtered = (text, re) =>
  linesWith(text, re).filter((n) => !commentLine(lineOf(text, n)));
const fmtLines = (hits) => `line(s) ${hits.slice(0, 6).join(", ")}`;

const pairWithin = (text, aRe, bRe, span) => {
  const as = linesWith(text, aRe).filter((n) => !commentLine(lineOf(text, n)));
  const bs = linesWith(text, bRe).filter((n) => !commentLine(lineOf(text, n)));
  const pairs = [];
  for (const a of as) {
    for (const b of bs) {
      if (Math.abs(a - b) <= span) pairs.push([a, b]);
    }
  }
  return pairs;
};

const PUBLIC_REGISTRY = "https?:\\/\\/(?:registry\\.npmjs\\.org|registry\\.yarnpkg\\.com)";

export const RULES = [
  {
    id: "D001",
    severity: "high",
    title: "Publishing with public access",
    test(ctx) {
      const pairs = pairWithin(
        ctx.text,
        /["']?publishConfig["']?\s*:/i,
        /["']?access["']?\s*:\s*["']public["']/i,
        4
      );
      const cli = filtered(ctx.text, /\bnpm\s+publish\b[^\n]*--access(?:=|\s+)public/i);
      if (!pairs.length && !cli.length) return null;
      const parts = [];
      if (pairs.length) {
        parts.push("publishConfig + access public (line pairs " + pairs.slice(0, 3).map(([a, b]) => `${a}/${b}`).join(", ") + ")");
      }
      if (cli.length) parts.push("CLI flag on " + fmtLines(cli));
      return parts.join("; ");
    },
    fix: "Omit publishConfig access public (or use restricted) and drop --access public; a mistakenly public internal package becomes a dependency-confusion target.",
  },
  {
    id: "D002",
    severity: "high",
    title: "Scoped registry pointed at public npm",
    test(ctx) {
      const re = new RegExp("@[\\w.-]+:registry\\s*=\\s*" + PUBLIC_REGISTRY + "/?", "i");
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Point @scope:registry at the private registry (with auth) so a same-name public package can never satisfy that scope; authenticate in CI with always-auth=true.",
  },
  {
    id: "D003",
    severity: "medium",
    title: "publishConfig registry set to public npm",
    test(ctx) {
      const pairs = pairWithin(
        ctx.text,
        /["']?publishConfig["']?\s*:/i,
        new RegExp("[\"']?registry[\"']?\\s*:\\s*[\"']" + PUBLIC_REGISTRY + "/?", "i"),
        4
      );
      if (!pairs.length) return null;
      return "publishConfig + public registry (line pairs " + pairs.slice(0, 3).map(([a, b]) => `${a}/${b}`).join(", ") + ")";
    },
    fix: "Remove the public registry from publishConfig for internal/scoped packages, or publish only to the private registry.",
  },
  {
    id: "D004",
    severity: "medium",
    title: "always-auth disabled in .npmrc",
    test(ctx) {
      const hits = filtered(ctx.text, /^\s*always-auth\s*=\s*false\b/i);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Set always-auth=true for the private registry so requests to it always carry auth and public fallbacks are never used silently.",
  },
  {
    id: "D005",
    severity: "medium",
    title: "Wildcard or latest dependency range",
    test(ctx) {
      const pairs = pairWithin(
        ctx.text,
        /["']?(?:dependencies|devDependencies|optionalDependencies|peerDependencies)["']?\s*:\s*\{/i,
        /["'][^"']+["']\s*:\s*["'](?:\*|latest|x)["']/i,
        5
      );
      if (!pairs.length) return null;
      return "wildcard/latest range next to dependencies (line pairs " + pairs.slice(0, 3).map(([a, b]) => `${a}/${b}`).join(", ") + ")";
    },
    fix: "Pin exact versions (or a lockfile with a private registry) — a wildcard/latest range lets a newly published or typosquatted package win resolution.",
  },
  {
    id: "D006",
    severity: "low",
    title: "Example marker suggests fixture, not live config",
    test(ctx) {
      if (/EXAMPLE ONLY|DO NOT USE|SAMPLE (PACKAGE|NPMRC|MANIFEST)|TEST ONLY|FIXTURE ONLY/i.test(ctx.text)) {
        return "file declares itself an example";
      }
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into real manifests keep live-looking confusion holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) {
      findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
    }
  }
  return {
    schema: "depconfcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `depconfcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
