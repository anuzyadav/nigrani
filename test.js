// Developed by Anuz Yadav, https://www.instagram.com/anuzz_yadu
"use strict";
const assert = require("node:assert/strict");
const { test } = require("node:test");
const Logs = require("./engine.js");

const line = (path, status = 200, ip = "192.0.2.1") => `${ip} - - [28/Dec/2026:09:15:00 +0545] "GET ${path} HTTP/1.1" ${status} 12`;
const ids = (path) => Logs.study(line(path)).findings.map((f) => f.id);

test("reads common and combined lines", () => {
  const v = Logs.parse('192.0.2.1 - sita [01/Jan/2027:23:59:01 +0545] "POST /a?b=\\"c\\" HTTP/2.0" 302 - "https://x.example/" "My \\"Browser\\""');
  assert.deepEqual([v.ip, v.day, v.hour, v.method, v.status], ["192.0.2.1", "2027-01-01", 23, "POST", 302]);
  assert.equal(Logs.parse(line("/")).agent, "");
});
test("lines it cannot read are counted, not hidden", () => {
  assert.equal(Logs.study("hello\n\n" + line("/")).unread, 1);
  assert.equal(Logs.parse(line("/").replace("Dec", "Xyz")), null);
});
test("finds each kind of trouble, encoded too", () => {
  assert.deepEqual(ids("/.env"), ["files"]);
  assert.deepEqual(ids("/x?f=..%252f..%252fetc%252fpasswd"), ["climb"]);
  assert.deepEqual(ids("/x?id=1+UNION+ALL+SELECT+2"), ["sql"]);
  assert.deepEqual(ids("/x?q=%3CScRiPt%3E"), ["script"]);
  assert.deepEqual(ids("/x?h=a;wget%20b"), ["command"]);
});
test("ordinary visits are left alone", () => {
  for (const p of ["/", "/environment", "/union-news/select-a-plan", "/blog/who-am-i", "/a%zz", "/cat;id=5", "/student-union"]) assert.deepEqual(ids(p), [], p);
});
test("counts guessing only after ten refusals", () => {
  assert.equal(Logs.study(Array(9).fill(line("/login", 401)).join("\n")).findings.length, 0);
  const s = Logs.study(Array(10).fill(line("/login", 401)).join("\n"));
  assert.deepEqual([s.findings[0].id, s.findings[0].count, s.people[0].bad], ["guess", 10, 10]);
});
test("answered requests come first", () => {
  const s = Logs.study([line("/.env"), ...Array(12).fill(line("/login", 403, "192.0.2.5"))].join("\n"));
  assert.deepEqual(s.findings.map((f) => f.id), ["files", "guess"]);
});
test("the hours add up", () => {
  const s = Logs.study(Logs.example());
  assert.equal(s.hours.reduce((n, h) => n + h.all, 0), s.total);
  assert.equal(s.hours.reduce((n, h) => n + h.bad, 0), s.people.reduce((n, p) => n + p.bad, 0));
  assert.equal(s.unread, 0);
});
