// Nigrani: read a web server log and spot trouble
// Developed by Anuz Yadav, https://www.instagram.com/anuzz_yadu
"use strict";

const Logs = (() => {
const LINE = /^(\S+) \S+ \S+ \[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) [+-]\d{4}\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

const RULES = [
  { id: "files", name: "Asked for secret files", test: (p) => /\/\.(env|git|svn|htpasswd|aws|ssh)\b|wp-config\.php\.|\.(sql|bak|old)(\.gz|\.zip)?$/.test(p), say: "These files can hold passwords. Keep them out of the public folder." },
  { id: "climb", name: "Tried to climb out of the folder", test: (p) => /\.\.[/\\]|\/etc\/passwd|win\.ini/.test(p), say: "Path traversal. Never build file names from what a visitor sends." },
  { id: "sql", name: "Database words in the address", test: (p) => /\bunion(\s|\/\*.*?\*\/)+(all(\s|\/\*.*?\*\/)+)?select\b|'\s*(or|and)\s+['\d]|\bsleep\(|information_schema|;\s*drop\s/.test(p), say: "SQL injection attempts. Use prepared statements everywhere." },
  { id: "script", name: "Script code in the address", test: (p) => /<script|javascript:|onerror\s*=|onload\s*=/.test(p), say: "Cross-site scripting attempts. Escape everything you print." },
  { id: "command", name: "System commands in the address", test: (p) => /[;|`]\s*(cat|wget|curl|id|whoami|sh|bash)\b(?!\s*=)|\$\(|\$\{jndi:/.test(p), say: "Command injection attempts. Do not pass visitor text to a shell." },
];

function open(text) {
  let now = text;
  for (let i = 0; i < 3; i++) {
    let next;
    try { next = decodeURIComponent(now.replace(/\+/g, " ")); } catch { break; }
    if (next === now) break;
    now = next;
  }
  return now.toLowerCase();
}

function parse(line) {
  const m = LINE.exec(line);
  if (!m) return null;
  const month = MONTHS.indexOf(m[3]) + 1;
  if (!month) return null;
  const [method, path = ""] = m[8].split(" ");
  return { ip: m[1], day: `${m[4]}-${String(month).padStart(2, "0")}-${m[2]}`, hour: Number(m[5]), method, path, status: Number(m[9]), agent: m[12] ?? "" };
}

/** Reads a whole log and returns counts, findings and addresses. */
function study(text) {
  const visits = [], hours = Array.from({ length: 24 }, () => ({ all: 0, bad: 0 })), people = new Map();
  let unread = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const v = parse(line);
    if (!v) { unread++; continue; }
    v.rules = RULES.filter((r) => r.test(open(v.path))).map((r) => r.id);
    visits.push(v);
    if (!people.has(v.ip)) people.set(v.ip, { ip: v.ip, all: 0, refused: 0, missing: 0, bad: 0 });
    const p = people.get(v.ip);
    p.all++;
    if (v.status === 401 || v.status === 403) p.refused++;
    if (v.status === 404) p.missing++;
  }
  const guess = new Set([...people.values()].filter((p) => p.refused >= 10).map((p) => p.ip));
  const probe = new Set([...people.values()].filter((p) => p.missing >= 20).map((p) => p.ip));
  for (const v of visits) {
    if (guess.has(v.ip) && (v.status === 401 || v.status === 403)) v.rules.push("guess");
    if (probe.has(v.ip) && v.status === 404) v.rules.push("probe");
    hours[v.hour].all++;
    if (v.rules.length) { hours[v.hour].bad++; people.get(v.ip).bad++; }
  }
  const extra = [
    { id: "guess", name: "Guessed passwords", say: "Ten or more refusals from one address. Limit tries and turn on two-step sign-in." },
    { id: "probe", name: "Searched for pages that do not exist", say: "Twenty or more missing pages from one address. Usually a scanner looking for weak software." },
  ];
  const findings = [...RULES, ...extra].map(({ id, name, say }) => {
    const hits = visits.filter((v) => v.rules.includes(id));
    return { id, name, say, count: hits.length, answered: hits.filter((v) => v.status >= 200 && v.status < 300).length, example: hits[0]?.path };
  }).filter((f) => f.count).sort((a, b) => b.answered - a.answered || b.count - a.count);
  return { total: visits.length, unread, hours, findings, people: [...people.values()].filter((p) => p.bad).sort((a, b) => b.bad - a.bad) };
}

/** A made-up log. Its addresses are kept for examples by RFC 5737. */
function example() {
  const lines = [], add = (ip, h, m, path, status, agent = "Mozilla/5.0") => lines.push(`${ip} - - [28/Dec/2026:${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:07 +0545] "GET ${path} HTTP/1.1" ${status} 512 "-" "${agent}"`);
  const pages = ["/", "/about", "/courses", "/contact", "/style.css", "/notice"];
  for (let h = 0; h < 24; h++) for (let n = 0; n < Math.round(6 + 12 * Math.max(0, Math.sin(((h - 6) / 14) * Math.PI))); n++) add(`198.51.100.${(h * 7 + n * 3) % 200 + 1}`, h, (n * 5) % 60, pages[(h + n) % 6], 200);
  for (let n = 0; n < 34; n++) add("203.0.113.9", 2, n, "/admin/login", 401);
  for (let n = 0; n < 26; n++) add("203.0.113.77", 14, n, `/old/plugin-${n}.php`, 404, "scanner");
  add("203.0.113.77", 14, 30, "/.env", 200, "scanner");
  add("203.0.113.77", 14, 31, "/.git/config", 404, "scanner");
  add("203.0.113.40", 21, 4, "/view?file=..%252f..%252fetc%252fpasswd", 400);
  add("203.0.113.40", 21, 5, "/news?id=1%27%20OR%20%271%27=%271", 500);
  add("203.0.113.40", 21, 6, "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 200);
  return lines.join("\n");
}

return { parse, study, open, example };
})();

if (typeof module === "object") module.exports = Logs;
