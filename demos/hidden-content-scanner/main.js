// Page logic. Text goes in with textContent only. Never innerHTML.
import { load, kindFor } from "./loader.js";

const $ = (id) => document.getElementById(id);
const MAX = 5_000_000;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function show(report, label) {
  const st = $("status");
  const ul = $("findings");
  while (ul.firstChild) ul.removeChild(ul.firstChild);
  if (report.error) {
    st.textContent = `${label}: ${report.error}`;
    return;
  }
  const n = report.findings.length;
  st.textContent = `${label} (${report.kind}, ${report.bytes} bytes): ` + (n === 0 ? "nothing found. This does not prove the file is safe." : `${n} finding(s), worst severity ${report.worst}.`);
  for (const f of report.findings) {
    const li = el("li", "item " + f.severity);
    li.append(el("span", "tag " + f.severity, f.severity.toUpperCase()), el("strong", "", f.rule + " "), el("span", "meta", `line ${f.line}, col ${f.col}`));
    li.append(el("div", "", f.message));
    if (f.snippet) li.append(el("code", "", f.snippet));
    ul.append(li);
  }
  if (report.truncated) ul.append(el("li", "meta", "More findings were cut off at the limit."));
}

async function main() {
  let scanner;
  try {
    scanner = await load(await fetch("scanner.wasm"));
  } catch {
    $("status").textContent = "The scanner file (scanner.wasm) did not load. Build it with scripts/build_wasm.sh.";
    return;
  }
  const samples = scanner.samples();
  const sel = $("sample");
  const blank = el("option", "", "Choose a sample");
  blank.value = "";
  sel.append(blank);
  samples.forEach((s, i) => {
    const o = el("option", "", s.name);
    o.value = String(i);
    sel.append(o);
  });
  sel.addEventListener("change", () => {
    if (sel.value === "") return;
    const s = samples[Number(sel.value)];
    show(scanner.scan(s.text, s.kind), s.name);
  });
  $("file").addEventListener("change", (ev) => {
    const file = ev.target.files[0];
    if (!file) return;
    if (file.size > MAX) {
      show({ error: "file is larger than 5 MB" }, file.name);
      return;
    }
    const r = new FileReader();
    r.onload = () => {
      const bytes = new Uint8Array(r.result);
      show(scanner.scan(bytes, kindFor(file.name, bytes)), file.name);
    };
    r.readAsArrayBuffer(file);
  });
  $("status").textContent = "Ready. Choose a file or a sample.";
}
main();
