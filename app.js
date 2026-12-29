// Developed by Anuz Yadav, https://www.instagram.com/anuzz_yadu
"use strict";

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
};
const svg = (tag, attrs = {}, ...children) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  node.append(...children);
  return node;
};

function render() {
  const s = Logs.study($("log").value);
  $("count").textContent = s.total ? `${s.total.toLocaleString("en")} visits read${s.unread ? `, ${s.unread} lines not understood` : ""}` : s.unread ? "These lines are not in a format Nigrani knows." : "Nothing to read yet.";
  const most = Math.max(1, ...s.hours.map((h) => h.all)), W = 960, H = 170, w = W / 24;
  $("chart").replaceChildren(svg("svg", { viewBox: `0 0 ${W} ${H + 20}`, preserveAspectRatio: "none", role: "img", "aria-label": "Visits in each hour of the day" }, ...s.hours.flatMap((h, n) => {
    const all = (h.all / most) * H, bad = (h.bad / most) * H;
    return [svg("rect", { class: "ok", x: n * w + 2, y: H - all, width: w - 4, height: all - bad }), svg("rect", { class: "bad", x: n * w + 2, y: H - bad, width: w - 4, height: bad }),
      ...(n % 3 ? [] : [svg("text", { x: n * w + w / 2, y: H + 16 }, `${n}:00`)])];
  })));
  $("found").replaceChildren(...(s.findings.length ? s.findings.map((f) => el("li", {}, el("strong", { textContent: f.count }), el("div", {}, el("h3", { textContent: f.name }), el("p", { textContent: f.say }),
    el("p", {}, f.answered ? el("b", { textContent: `${f.answered} got a normal answer. Look at these first. ` }) : "", el("code", { textContent: f.example.slice(0, 120) })))))
    : [el("li", { className: "calm", textContent: s.total ? "Nothing suspicious was found. That is a good sign, not a promise." : "Paste a log to begin." })]));
  $("who").replaceChildren(el("tr", {}, ...["Address", "Suspicious", "All visits"].map((t) => el("th", { textContent: t }))),
    ...s.people.slice(0, 12).map((p) => el("tr", {}, ...[p.ip, p.bad, p.all].map((t) => el("td", { textContent: t })))));
}

$("log").addEventListener("input", render);
$("demo").addEventListener("click", () => { $("log").value = Logs.example(); render(); });
$("file").addEventListener("change", async () => { const [f] = $("file").files; if (f) { $("log").value = await f.text(); render(); } });
$("demo").click();
