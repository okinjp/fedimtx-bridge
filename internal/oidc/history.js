// Login history, kept only in this browser (spec 10). The bridge never
// stores it: on a successful login it leaves the account in a short
// cookie (fmb-last), and this script moves that value into localStorage
// the next time the login page is shown, then clears the cookie.
// Entries are what a tap submits, newest first, at most MAX kept; the
// first SHOW render as rows and the rest stay folded behind a toggle.
(function () {
  "use strict";
  var KEY = "fedimtx-history-v1", MAX = 10, SHOW = 3;
  function load() {
    try {
      var v = JSON.parse(localStorage.getItem(KEY));
      return Array.isArray(v) ? v.filter(function (x) { return typeof x === "string" && x; }) : [];
    } catch (e) { return []; }
  }
  function save(list) {
    try { localStorage.setItem(KEY, JSON.stringify(list.slice(0, MAX))); } catch (e) {}
  }
  var m = document.cookie.match(/(?:^|; )fmb-last=([^;]*)/);
  if (m) {
    var v = "";
    try { v = decodeURIComponent(m[1]); } catch (e) {}
    if (v) {
      save([v].concat(load().filter(function (x) { return x !== v; })));
    }
    document.cookie = "fmb-last=; Path=/; Max-Age=0";
  }
  var box = document.getElementById("history");
  if (!box) return;
  var main = document.getElementById("hist-main"),
      more = document.getElementById("hist-more"),
      toggle = document.getElementById("hist-toggle");
  function row(value) {
    var wrap = document.createElement("div");
    wrap.className = "hrow";
    var form = document.createElement("form");
    form.method = "post";
    form.action = "/authorize";
    form.className = "hform";
    var hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = "handle";
    hidden.value = value;
    var btn = document.createElement("button");
    btn.type = "submit";
    btn.className = "hbtn";
    btn.textContent = value + " で進む";
    form.appendChild(hidden);
    form.appendChild(btn);
    var del = document.createElement("button");
    del.type = "button";
    del.className = "hdel";
    del.textContent = "×";
    del.setAttribute("aria-label", value + " を履歴から消す");
    del.addEventListener("click", function () {
      save(load().filter(function (x) { return x !== value; }));
      render();
    });
    wrap.appendChild(form);
    wrap.appendChild(del);
    return wrap;
  }
  function render() {
    var list = load();
    box.hidden = list.length === 0;
    main.textContent = "";
    more.textContent = "";
    more.hidden = true;
    list.forEach(function (value, i) {
      (i < SHOW ? main : more).appendChild(row(value));
    });
    var folded = list.length - SHOW;
    toggle.hidden = folded <= 0;
    toggle.textContent = folded > 0 ? "▸ ほか" + folded + "件" : "";
  }
  toggle.addEventListener("click", function () {
    var open = more.hidden;
    more.hidden = !open;
    var folded = load().length - SHOW;
    toggle.textContent = (open ? "▾ ほか" : "▸ ほか") + folded + "件";
  });
  render();
})();
