(function () {
  "use strict";
  const D = globalThis.SHADOW_DATA;
  const S = globalThis.Sigma;
  const $ = (id) => document.getElementById(id);
  const MAX_LINES = 1000;
  const MAX_CHARS = 300000;

  function el(tag, props, children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
    for (const child of children || []) node.append(child);
    return node;
  }

  for (const [i, s] of D.samples.entries()) $("sample").append(el("option", { value: String(i) }, [s.id]));

  function parse(text) {
    const events = [], lines = [], errors = [];
    text.split("\n").forEach((raw, i) => {
      if (!raw.trim()) return;
      try {
        const obj = JSON.parse(raw);
        if (obj === null || typeof obj !== "object" || Array.isArray(obj)) throw new Error("not a JSON object");
        events.push(obj);
        lines.push(i + 1);
      } catch (e) {
        errors.push("Line " + (i + 1) + ": " + e.message);
      }
    });
    return { events, lines, errors };
  }

  function describe(e) {
    if (e["cs-host"] !== undefined) {
      const bytes = e["cs-bytes"] !== undefined ? ", " + e["cs-bytes"] + " bytes sent" : "";
      return [e.time, e["cs-method"], e["c-uri"] || e["cs-host"]].filter((x) => x !== undefined).join(" ") + bytes;
    }
    if (e.query !== undefined) return [e.time, e.src_ip, "looked up", e.query].filter((x) => x !== undefined).join(" ");
    if (e.Image !== undefined) return [e.time, e.Image].filter((x) => x !== undefined).join(" ");
    return JSON.stringify(e).slice(0, 160);
  }

  function run() {
    const text = $("log").value;
    if (text.length > MAX_CHARS) { $("read-status").textContent = "That is too much text for this page (limit " + MAX_CHARS.toLocaleString() + " characters)."; $("rules").replaceChildren(); $("summary").textContent = ""; return; }
    const { events, lines, errors } = parse(text);
    if (events.length > MAX_LINES) { $("read-status").textContent = "Too many lines (limit " + MAX_LINES + ")."; $("rules").replaceChildren(); $("summary").textContent = ""; return; }
    $("read-status").textContent = events.length + " line" + (events.length === 1 ? "" : "s") + " read" + (errors.length ? ". " + errors.slice(0, 3).join(" ") + (errors.length > 3 ? " (and " + (errors.length - 3) + " more)" : "") : ".");
    let results;
    try {
      results = S.evaluateDetailed(D.rules, events, $("filters").checked ? D.filters : []);
    } catch (e) {
      $("summary").textContent = "";
      $("rules").replaceChildren(el("p", { class: "err" }, ["Could not run the rules: " + e.message]));
      return;
    }
    const cards = [];
    let fired = 0;
    for (const r of results) {
      const isCorr = Boolean(r.rule.correlation);
      const count = isCorr ? r.alerts.length : r.indexes.length;
      if (count) fired++;
      const kids = [
        el("h3", {}, [
          el("span", { class: "badge " + (count ? "fired" : "quiet") }, [count ? "FIRED" : "QUIET"]),
          r.rule.title,
          el("span", { class: "lvl" }, [r.rule.level + (isCorr ? ", correlation" : ", " + (r.rule.logsource.category || "") + " log")]),
        ]),
        el("p", { class: "small" }, [r.rule.summary]),
      ];
      if (isCorr && count) {
        kids.push(el("ul", { class: "hits" }, r.alerts.map((a) => el("li", {}, [Object.entries(a.group).map(([k, v]) => k + " " + v).join(", ") + ": " + a.count + " large uploads within one hour"]))));
      } else if (count) {
        kids.push(el("ul", { class: "hits" }, r.indexes.slice(0, 8).map((i) => el("li", {}, ["line " + lines[i] + ": " + describe(events[i])]))));
        if (r.indexes.length > 8) kids.push(el("p", { class: "small" }, ["and " + (r.indexes.length - 8) + " more lines"]));
      }
      kids.push(el("details", {}, [el("summary", {}, ["Read the rule (Sigma)"]), el("pre", {}, [r.rule.yaml])]));
      cards.push(el("div", { class: "card" }, kids));
    }
    $("rules").replaceChildren(...cards);
    $("summary").textContent = fired + " of " + results.length + " rules fired" + ($("filters").checked ? ", with the sanctioned-services filters on." : ", with the filters off.");
  }

  function loadSample(i) {
    const s = D.samples[i];
    $("log").value = s.lines.join("\n");
    $("sample-note").textContent = s.note;
    run();
  }

  // ---- one-click edits, done on the parsed lines so the JSON stays valid ----
  function mapLines(fn) {
    const out = [];
    for (const raw of $("log").value.split("\n")) {
      if (!raw.trim()) continue;
      try { out.push(JSON.stringify(fn(JSON.parse(raw)))); } catch (e) { out.push(raw); }
    }
    $("log").value = out.join("\n");
    run();
  }
  const aiHosts = new Set(D.rules.flatMap((r) => {
    const found = [];
    const walk = (v) => { if (Array.isArray(v)) v.forEach(walk); else if (v && typeof v === "object") Object.values(v).forEach(walk); else if (typeof v === "string" && /^[a-z0-9.-]+\.[a-z]{2,}$/.test(v)) found.push(v); };
    walk(r.detection);
    return found;
  }));
  $("t-bytes").addEventListener("click", () => mapLines((e) => (typeof e["cs-bytes"] === "number" && e["cs-bytes"] >= 200000 ? Object.assign(e, { "cs-bytes": 199999 }) : e)));
  $("t-sub").addEventListener("click", () => mapLines((e) => {
    for (const f of ["cs-host", "query"]) if (typeof e[f] === "string" && aiHosts.has(e[f])) e[f] = "app." + e[f];
    return e;
  }));
  $("t-copilot").addEventListener("click", () => {
    const line = JSON.stringify({ time: "2026-11-17T15:00:00", src_ip: "10.20.0.30", dst_ip: "203.0.113.10", "cs-host": "copilot.microsoft.com", "cs-method": "POST", "cs-bytes": 450000, "sc-bytes": 2000, "sc-status": 200, "c-useragent": "Mozilla/5.0" });
    $("log").value = ($("log").value.trimEnd() + "\n" + line).trim();
    run();
  });
  $("t-reset").addEventListener("click", () => loadSample(Number($("sample").value)));
  $("sample").addEventListener("change", (e) => loadSample(Number(e.target.value)));
  $("log").addEventListener("input", run);
  $("filters").addEventListener("change", run);
  loadSample(0);
})();
