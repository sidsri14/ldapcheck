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

const clean = () => `const filter = "(objectClass=person)";
const res = await conn.search(base, filter);`;

test("a literal filter produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("L001 flags concatenated filters", () => {
  assert.equal(hit(`const filter = "(&(uid=" + user + "))";`, "L001"), 1);
  assert.equal(hit(clean(), "L001"), 0);
});

test("L002 flags f-string filters", () => {
  assert.equal(hit(`q = f"(uid={username})"`, "L002"), 1);
  assert.equal(hit(clean(), "L002"), 0);
});

test("L003 flags ldapsearch substitution", () => {
  assert.equal(hit(`os.system(f"ldapsearch -x '(uid={user})'")`, "L003"), 1);
  assert.equal(hit(clean(), "L003"), 0);
});

test("L004 flags .format filters", () => {
  assert.equal(hit(`q = "(&(uid={}))".format(user)`, "L004"), 1);
  assert.equal(hit(clean(), "L004"), 0);
});

test("L005 flags %-format filters", () => {
  assert.equal(hit(`q = "(uid=%s)" % user`, "L005"), 1);
  assert.equal(hit(clean(), "L005"), 0);
});

test("L006 flags raw request filters", () => {
  assert.equal(hit(`conn.search(base, request.args.get("filter"))`, "L006"), 1);
  assert.equal(hit(clean(), "L006"), 0);
});

test("L007 flags hardcoded bind passwords", () => {
  assert.equal(hit(`conn.bind("cn=admin,dc=corp,dc=net", password="hunter2")`, "L007"), 1);
  assert.equal(hit(clean(), "L007"), 0);
});

test("L008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "L008"), 1);
  assert.equal(hit(clean(), "L008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# conn.search(base, request.args.get("filter"))`, "L006"), 0);
  assert.equal(hit(`// const filter = "(&(uid=" + user + "))";`, "L001"), 0);
});

test("one file can raise several findings", () => {
  const bad = `const filter = "(&(uid=" + user + "))";\nq = f"(uid={username})"\n// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("L001"));
  assert.ok(rules.includes("L002"));
  assert.ok(rules.includes("L008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`const filter = "(&(uid=" + user + "))";`));
  assert.match(text, /L001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["L001", "L002", "L003", "L004", "L005", "L006", "L007", "L008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
