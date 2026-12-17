// Audit LDAP query code text — handlers, directory clients, scripts — for
// the shapes behind LDAP injection: concatenated filters, f-string and
// .format/% filter templates, ldapsearch CLI strings, raw request values
// passed as filters, and hardcoded bind passwords.
//
// It reads text with line-scoped regexes — no directory is queried, no
// bind is attempted, nothing is evaluated. A comment marker or an exempt
// tag suppresses the finding. The README says so plainly: a clean report
// means "no obvious LDAP injection shape", not "queries are safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const commentLine = (line) => /^\s*(#|\/\/|\*)/.test(line) || /ldapcheck:ignore|intentional|exempt/i.test(line);
const FILTER = /\((?:\w[\w-]*=|&|\||!)/;
const PLACEHOLDER = /change_?me|placeholder|xxxx|your[_-]?password|<[^>]+>/i;

export const RULES = [
  {
    id: "L001",
    severity: "high",
    title: "Filter string built by concatenation",
    test(ctx) {
      const hits = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        try {
          if (!commentLine(line) && FILTER.test(line) && /["']\s*\+|\+\s*["']/.test(line)) hits.push(i + 1);
        } catch { /* ignore */ }
      });
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Escape the value (RFC 4515: \\28 \\29 \\2a \\5c \\00 and friends) or use a parameterised filter helper; a + joins input into filter syntax.",
  },
  {
    id: "L002",
    severity: "high",
    title: "Filter built with an f-string template",
    test(ctx) {
      const hits = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        try {
          if (!commentLine(line) && FILTER.test(line) && /\bf["'][^"']*\{[^}]+\}/.test(line)) hits.push(i + 1);
        } catch { /* ignore */ }
      });
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Template the filter with escaped values only; an f-string embeds whatever the caller sent between ( and ).",
  },
  {
    id: "L003",
    severity: "high",
    title: "ldapsearch invocation with substitution",
    test(ctx) {
      const hits = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        try {
          if (!commentLine(line) && /\bldapsearch\b/.test(line) && /[$+{]|\$\{|%s/.test(line) && /(uid=|cn=|mail=|filter|\(uid|\(cn|\(\w+=)/.test(line)) hits.push(i + 1);
        } catch { /* ignore */ }
      });
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Run ldapsearch with an argv array (no shell) and escape the filter value; shell-built ldapsearch strings allow both shell and LDAP injection.",
  },
  {
    id: "L004",
    severity: "medium",
    title: "Filter built with .format()",
    test(ctx) {
      const hits = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        try {
          if (!commentLine(line) && FILTER.test(line) && /\.format\s*\(/.test(line)) hits.push(i + 1);
        } catch { /* ignore */ }
      });
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Escape each substituted value before formatting, or better, pass a structured filter; .format puts raw input inside the filter.",
  },
  {
    id: "L005",
    severity: "medium",
    title: "Filter built with % formatting",
    test(ctx) {
      const hits = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        try {
          if (!commentLine(line) && FILTER.test(line) && /["']\s*%\s*[\w(]/.test(line)) hits.push(i + 1);
        } catch { /* ignore */ }
      });
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use an escaped value with a parameterised query; %-formatting splices input into the filter grammar.",
  },
  {
    id: "L006",
    severity: "medium",
    title: "Raw request value passed as filter",
    test(ctx) {
      const hits = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        try {
          if (!commentLine(line) && /\.search(?:_s|_ext)?\s*\(|search_s\s*\(|search\s*\(/.test(line) && /req\b|request\b|request\.args|request\.form|params\b|query\b|user_input/.test(line)) hits.push(i + 1);
        } catch { /* ignore */ }
      });
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Do not pass request values straight into the filter argument; read the named field, escape it, and construct the filter yourself.",
  },
  {
    id: "L007",
    severity: "low",
    title: "Hardcoded bind password",
    test(ctx) {
      const hits = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        try {
          if (commentLine(line)) return;
          const m = /pass(?:word|wd)?\s*=\s*["']([^"']{3,})["']/i.exec(line);
          if (m && !PLACEHOLDER.test(m[1])) hits.push(i + 1);
        } catch { /* ignore */ }
      });
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Load the bind password from a secret store or environment; a literal password in source ships in every clone and log.",
  },
  {
    id: "L008",
    severity: "low",
    title: "Example marker suggests fixture, not live queries",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (LDAP|FILTER)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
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
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "ldapcheck/report/v1",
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
    `ldapcheck ${report.schema} lines=${report.lines}`,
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
