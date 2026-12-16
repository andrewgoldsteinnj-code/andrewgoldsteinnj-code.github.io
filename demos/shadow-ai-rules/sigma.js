// A JavaScript port of detections/sigma_eval.py: the small Sigma matcher the kit's tests use.
// Supports what the seven rules and two filters use: field matching with contains, startswith,
// endswith, all, cased and the numeric modifiers; conditions with and, or, not, parentheses and
// "1 of" / "all of"; event_count correlations; and global filters. Anything else throws
// UnsupportedSigma, so a rule can't pass by being half read.
// tests/test_web_parity.py runs this file and the Python on the same inputs and fails on any
// difference. No network, no storage.
(function () {
  "use strict";

  class UnsupportedSigma extends Error {}

  const NUMERIC = new Set(["gt", "gte", "lt", "lte"]);
  const COMPARE = {
    gt: (a, b) => a > b, gte: (a, b) => a >= b, lt: (a, b) => a < b, lte: (a, b) => a <= b, eq: (a, b) => a === b,
  };

  function pyStr(v) {
    if (v === true) return "True";
    if (v === false) return "False";
    return String(v);
  }

  function toNumber(actual) {
    if (typeof actual === "number") return actual;
    if (typeof actual === "boolean") return actual ? 1 : 0;
    if (typeof actual === "string") {
      const t = actual.trim();
      return /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(t) ? Number(t) : null;
    }
    return null;
  }

  // fnmatch with only * and ? special (the Python escapes [ so it is a plain character).
  function globToRegExp(pattern) {
    let out = "^";
    for (const ch of pattern) {
      if (ch === "*") out += "[\\s\\S]*";
      else if (ch === "?") out += "[\\s\\S]";
      else out += ch.replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&");
    }
    return new RegExp(out + "$");
  }
  function fnmatchcase(name, pattern) { return globToRegExp(pattern).test(name); }

  function valueMatches(actual, expected, mods) {
    const numeric = mods.filter((m) => NUMERIC.has(m));
    if (numeric.length) {
      if (mods.length !== 1 || typeof expected === "boolean" || typeof expected !== "number") {
        throw new UnsupportedSigma("numeric modifier " + mods.join("|") + " needs one plain number");
      }
      const value = toNumber(actual);
      if (value === null) return false;
      return COMPARE[mods[0]](value, expected);
    }
    if (expected === null) return actual === null || actual === undefined;
    if (actual === null || actual === undefined) return false;
    let a = pyStr(actual), e = pyStr(expected);
    if (mods.includes("re")) throw new UnsupportedSigma("the re modifier is not in the browser copy");
    if (!mods.includes("cased")) { a = a.toLowerCase(); e = e.toLowerCase(); }
    let pattern = e;
    if (mods.includes("contains")) pattern = "*" + e + "*";
    else if (mods.includes("startswith")) pattern = e + "*";
    else if (mods.includes("endswith")) pattern = "*" + e;
    return fnmatchcase(a, pattern);
  }

  function blockMatches(event, block) {
    for (const [key, expected] of Object.entries(block)) {
      const [field, ...mods] = key.split("|");
      const values = Array.isArray(expected) ? expected : [expected];
      const actual = Object.prototype.hasOwnProperty.call(event, field) ? event[field] : null;
      const hits = values.map((v) => valueMatches(actual, v, mods));
      if (!(mods.includes("all") ? hits.every(Boolean) : hits.some(Boolean))) return false;
    }
    return true;
  }

  function itemMatches(event, item) {
    const blocks = Array.isArray(item) ? item : [item];
    return blocks.some((b) => blockMatches(event, b));
  }

  // ---- condition ------------------------------------------------------------
  function tokens(text) {
    const out = [];
    const re = /\s*(\(|\)|[A-Za-z0-9_*]+)/y;
    let pos = 0;
    text = text.trim();
    while (pos < text.length) {
      re.lastIndex = pos;
      const m = re.exec(text);
      if (!m) throw new UnsupportedSigma("condition: cannot read " + text.slice(pos));
      out.push(m[1]);
      pos = re.lastIndex;
    }
    return out;
  }

  function parseCondition(text) {
    const toks = tokens(text);
    let pos = 0;
    const peek = () => (pos < toks.length ? toks[pos] : null);
    const take = () => toks[pos++];
    function expr() {
      let node = term();
      while (peek() === "or") { take(); node = ["or", node, term()]; }
      return node;
    }
    function term() {
      let node = factor();
      while (peek() === "and") { take(); node = ["and", node, factor()]; }
      return node;
    }
    function factor() {
      const tok = peek() !== null ? take() : null;
      if (tok === "not") return ["not", factor()];
      if (tok === "(") {
        const node = expr();
        if (take() !== ")") throw new UnsupportedSigma("condition: missing )");
        return node;
      }
      if (tok === "1" || tok === "all") {
        if (take() !== "of") throw new UnsupportedSigma("condition: expected 'of'");
        return [tok === "1" ? "any" : "all", take()];
      }
      if (tok === null || ["and", "or", ")", "of"].includes(tok)) throw new UnsupportedSigma("condition: unexpected " + tok);
      return ["name", tok];
    }
    const node = expr();
    if (pos !== toks.length) throw new UnsupportedSigma("condition: trailing " + toks.slice(pos).join(" "));
    return node;
  }

  function evalNode(node, event, detection) {
    const kind = node[0];
    if (kind === "name") {
      if (!(node[1] in detection) || node[1] === "condition") throw new UnsupportedSigma("condition names unknown selection " + node[1]);
      return itemMatches(event, detection[node[1]]);
    }
    if (kind === "not") return !evalNode(node[1], event, detection);
    if (kind === "and") return evalNode(node[1], event, detection) && evalNode(node[2], event, detection);
    if (kind === "or") return evalNode(node[1], event, detection) || evalNode(node[2], event, detection);
    const names = Object.keys(detection).filter((n) => n !== "condition" && (node[1] === "them" || fnmatchcase(n, node[1])));
    if (!names.length) throw new UnsupportedSigma("condition pattern " + node[1] + " names nothing");
    const hits = names.map((n) => itemMatches(event, detection[n]));
    return kind === "any" ? hits.some(Boolean) : hits.every(Boolean);
  }

  function matches(rule, event, filters) {
    const det = rule.detection;
    if (!evalNode(parseCondition(det.condition), event, det)) return false;
    for (const flt of filters || []) {
      const body = flt.filter;
      if (body.rules.includes(rule.id) || (rule.name && body.rules.includes(rule.name))) {
        const fdet = {};
        for (const [k, v] of Object.entries(body)) if (k !== "rules") fdet[k] = v;
        if (!evalNode(parseCondition(fdet.condition), event, fdet)) return false;
      }
    }
    return true;
  }

  // ---- correlation --------------------------------------------------------------
  const UNITS = { s: 1000, m: 60000, h: 3600000, d: 86400000 };
  function timespan(text) {
    const m = /^(\d+)([smhd])$/.exec(String(text));
    if (!m) throw new UnsupportedSigma("timespan " + text);
    return Number(m[1]) * UNITS[m[2]];
  }
  function parseTime(text) {
    const s = String(text);
    const withZone = /(Z|[+-]\d\d:?\d\d)$/.test(s) ? s : s + "Z";
    const t = Date.parse(withZone);
    if (Number.isNaN(t)) throw new UnsupportedSigma("cannot read the time " + s);
    return t;
  }

  function correlate(rule, baseRules, events, filters) {
    const corr = rule.correlation;
    const span = timespan(corr.timespan);
    const entries = Object.entries(corr.condition);
    if (entries.length !== 1 || !(entries[0][0] in COMPARE)) throw new UnsupportedSigma("correlation condition");
    const [op, limit] = entries[0];
    for (const r of corr.rules) if (!(r in baseRules)) throw new UnsupportedSigma("refers to an unknown rule " + r);
    const groupBy = corr["group-by"] || [];
    const hits = events.filter((e) => corr.rules.some((r) => matches(baseRules[r], e, filters)));
    const groups = new Map();
    for (const e of hits) {
      const key = JSON.stringify(groupBy.map((f) => (f in e ? e[f] : null)));
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(parseTime(e.time));
    }
    const alerts = [];
    for (const [key, times] of groups) {
      times.sort((a, b) => a - b);
      let start = 0;
      for (let end = 0; end < times.length; end++) {
        while (times[end] - times[start] > span) start++;
        if (COMPARE[op](end - start + 1, limit)) {
          const group = {};
          JSON.parse(key).forEach((v, i) => { group[groupBy[i]] = v; });
          alerts.push({ group, count: end - start + 1 });
          break;
        }
      }
    }
    return alerts;
  }

  // For each rule: which event indexes matched, or the correlation alerts.
  function evaluateDetailed(rules, events, filters) {
    const byName = {};
    for (const r of rules) if (r.name && r.detection) byName[r.name] = r;
    return rules.map((rule) => {
      if (rule.correlation) return { rule, alerts: correlate(rule, byName, events, filters), indexes: [] };
      const indexes = [];
      events.forEach((e, i) => { if (matches(rule, e, filters)) indexes.push(i); });
      return { rule, alerts: [], indexes };
    });
  }

  function evaluate(rules, events, filters) {
    const out = {};
    for (const r of evaluateDetailed(rules, events, filters)) out[r.rule.title] = r.rule.correlation ? r.alerts.length : r.indexes.length;
    return out;
  }

  const api = { UnsupportedSigma, matches, correlate, evaluate, evaluateDetailed, fnmatchcase };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  globalThis.Sigma = api;
})();
