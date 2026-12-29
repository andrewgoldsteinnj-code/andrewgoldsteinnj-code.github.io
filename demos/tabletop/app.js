// Solo tabletop. Text from the scenarios is data: it is only ever set with
// textContent, never as HTML. No network, no storage.
(function () {
  "use strict";
  var app = document.getElementById("app");
  var scenarios = window.SCENARIOS || [];
  var state = null;

  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text !== undefined && text !== null) { e.textContent = text; }
    if (cls) { e.className = cls; }
    return e;
  }
  function paras(parent, text) {
    String(text).split(/\n\s*\n/).forEach(function (p) { parent.appendChild(el("p", p.replace(/\s*\n\s*/g, " "))); });
  }
  function clear() { while (app.firstChild) { app.removeChild(app.firstChild); } }
  function focusTop() { app.setAttribute("tabindex", "-1"); app.focus(); window.scrollTo(0, 0); }

  function home() {
    state = null;
    clear();
    var card = el("section", null, "card");
    card.appendChild(el("h2", "Pick a scenario"));
    card.appendChild(el("p", "Each one is a 90 minute group exercise, cut down to one decision per step. You get five steps, pick what you would do, and see why. At the end you get an after-action sheet you can copy or print.", "note"));
    scenarios.forEach(function (s) {
      var b = el("button", s.title);
      b.type = "button";
      b.addEventListener("click", function () { start(s); });
      var wrap = el("p");
      wrap.appendChild(b);
      card.appendChild(wrap);
    });
    app.appendChild(card);
  }

  function start(s) {
    state = { s: s, i: 0, picks: [] };
    clear();
    var card = el("section", null, "card");
    card.appendChild(el("h2", s.title));
    card.appendChild(el("h3", "The company (fictional)"));
    paras(card, s.company);
    card.appendChild(el("p", "Play it as the person who has to decide at each step. The guide has the full group version: " + s.guide, "note"));
    var go = el("button", "Start");
    go.type = "button";
    go.addEventListener("click", function () { showInject(); });
    var back = el("button", "Back", "secondary");
    back.type = "button";
    back.addEventListener("click", home);
    var act = el("div", null, "actions");
    act.appendChild(go); act.appendChild(back);
    card.appendChild(act);
    app.appendChild(card);
    focusTop();
  }

  function showInject() {
    var s = state.s, inj = s.injects[state.i];
    clear();
    var card = el("section", null, "card");
    card.appendChild(el("p", "Step " + (state.i + 1) + " of " + s.injects.length, "progress"));
    card.appendChild(el("h2", inj.title));
    card.appendChild(el("p", "Time in the exercise: " + inj.time, "meta"));
    var story = el("div", null, "story");
    paras(story, inj.story);
    card.appendChild(story);
    card.appendChild(el("h3", s.ask));
    var list = el("ul", null, "opts");
    var fb = el("div");
    inj.options.forEach(function (o, idx) {
      var li = el("li");
      var b = el("button", o.text);
      b.type = "button";
      b.addEventListener("click", function () { choose(idx, list, fb, b); });
      li.appendChild(b);
      list.appendChild(li);
    });
    card.appendChild(list);
    card.appendChild(fb);
    app.appendChild(card);
    focusTop();
  }

  function choose(idx, list, fb, btn) {
    var s = state.s, inj = s.injects[state.i], o = inj.options[idx];
    state.picks[state.i] = idx;
    Array.prototype.forEach.call(list.querySelectorAll("button"), function (b) { b.disabled = true; });
    btn.className = "picked";
    var good = o.practices.length > 0;
    var box = el("div", null, "feedback" + (good ? " good" : ""));
    box.appendChild(el("strong", good ? "This matches good practice. " : "This is a gap. "));
    box.appendChild(document.createTextNode(o.feedback));
    fb.appendChild(box);
    if (inj.note) {
      var n = el("p", "Facilitator note: " + inj.note, "note");
      fb.appendChild(n);
    }
    if (!good) {
      var better = inj.options.filter(function (x) { return x.practices.length > 0; });
      if (better.length) {
        fb.appendChild(el("p", "A stronger move here: " + better[0].text, "note"));
      }
    }
    var last = state.i === s.injects.length - 1;
    var next = el("button", last ? "See my after-action sheet" : "Next step");
    next.type = "button";
    next.addEventListener("click", function () {
      if (last) { sheet(); } else { state.i += 1; showInject(); }
    });
    var act = el("div", null, "actions");
    act.appendChild(next);
    fb.appendChild(act);
    next.focus();
  }

  function covered() {
    var set = {};
    state.s.injects.forEach(function (inj, i) {
      var o = inj.options[state.picks[i]];
      if (o) { o.practices.forEach(function (p) { set[p] = true; }); }
    });
    return set;
  }

  function sheet() {
    var s = state.s, cov = covered();
    clear();
    var card = el("section", null, "card");
    card.appendChild(el("h2", "After-action sheet: " + s.title));
    card.appendChild(el("p", "Solo run. Fictional scenario. Your choices below are what you picked, not what a real team did.", "note"));
    card.appendChild(el("h3", "What you chose"));
    var t = el("table");
    var head = el("tr");
    ["Step", "Your choice", "Result"].forEach(function (h) { head.appendChild(el("th", h)); });
    t.appendChild(head);
    s.injects.forEach(function (inj, i) {
      var o = inj.options[state.picks[i]];
      var r = el("tr");
      r.appendChild(el("td", (i + 1) + ". " + inj.title));
      r.appendChild(el("td", o ? o.text : "Not answered"));
      r.appendChild(el("td", o && o.practices.length ? "Good practice" : "Gap"));
      t.appendChild(r);
    });
    card.appendChild(t);

    var hit = [], miss = [];
    s.practices.forEach(function (p, i) { (cov[i] ? hit : miss).push(p); });
    card.appendChild(el("h3", "Good practice your choices covered (" + hit.length + " of " + s.practices.length + ")"));
    var ul1 = el("ul");
    hit.forEach(function (p) { ul1.appendChild(el("li", p)); });
    if (!hit.length) { ul1.appendChild(el("li", "None this time.")); }
    card.appendChild(ul1);
    card.appendChild(el("h3", "Not covered by your choices"));
    card.appendChild(el("p", "You only pick one move per step, so an item here may be something you would also do. Treat each as a question for your own team.", "note"));
    var ul2 = el("ul");
    miss.forEach(function (p) { ul2.appendChild(el("li", p)); });
    if (!miss.length) { ul2.appendChild(el("li", "None.")); }
    card.appendChild(ul2);

    card.appendChild(el("h3", "Three action items for your own team"));
    var rows = [];
    for (var k = 0; k < 3; k++) {
      var row = el("div", null, "row");
      var a = el("input"); a.type = "text"; a.setAttribute("aria-label", "Action item " + (k + 1)); a.placeholder = "Action";
      var w = el("input"); w.type = "text"; w.setAttribute("aria-label", "Owner " + (k + 1)); w.placeholder = "Owner";
      var d = el("input"); d.type = "text"; d.setAttribute("aria-label", "Date " + (k + 1)); d.placeholder = "Date";
      row.appendChild(a); row.appendChild(w); row.appendChild(d);
      card.appendChild(row);
      rows.push([a, w, d]);
    }
    var status = el("p", "", "note");
    status.setAttribute("role", "status");
    var copy = el("button", "Copy as text");
    copy.type = "button";
    copy.addEventListener("click", function () {
      var txt = asText(hit, miss, rows);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(function () { status.textContent = "Copied."; }, function () { status.textContent = "Copy failed. Use Print and save as PDF instead."; });
      } else { status.textContent = "Copy is not available here. Use Print instead."; }
    });
    var print = el("button", "Print or save as PDF", "secondary");
    print.type = "button";
    print.addEventListener("click", function () { window.print(); });
    var again = el("button", "Try another scenario", "secondary");
    again.type = "button";
    again.addEventListener("click", home);
    var act = el("div", null, "actions");
    act.appendChild(copy); act.appendChild(print); act.appendChild(again);
    card.appendChild(act);
    card.appendChild(status);
    app.appendChild(card);
    focusTop();
  }

  function asText(hit, miss, rows) {
    var s = state.s, out = [];
    out.push("After-action sheet: " + s.title, "Solo run, fictional scenario.", "", "What I chose");
    s.injects.forEach(function (inj, i) {
      var o = inj.options[state.picks[i]];
      out.push((i + 1) + ". " + inj.title + ": " + (o ? o.text : "Not answered") + " [" + (o && o.practices.length ? "good practice" : "gap") + "]");
    });
    out.push("", "Covered (" + hit.length + " of " + s.practices.length + ")");
    hit.forEach(function (p) { out.push("- " + p); });
    out.push("", "Not covered by my choices");
    miss.forEach(function (p) { out.push("- " + p); });
    out.push("", "Action items");
    rows.forEach(function (r, i) { out.push((i + 1) + ". " + (r[0].value || "(blank)") + " | owner: " + (r[1].value || "(blank)") + " | date: " + (r[2].value || "(blank)")); });
    return out.join("\n");
  }

  home();
})();
