/* Operator console script. First party, no framework, no dynamic code, and data is
 * only ever placed with textContent and DOM nodes, never parsed as markup.
 * It only: polls /console/api/requests?after= every 5 s while the tab is visible
 * and prepends new rows; keeps the "updated n s ago" label current; opens the
 * IP profile panel from /console/api/ip/<ip> on row click; refreshes the stat
 * cards from /console/api/summary every 60 s. Every page works without it.
 */
(function () {
  "use strict";

  var POLL_MS = 5000;
  var SUMMARY_MS = 60000;
  var CLASS_LABELS = {
    scanner: "Scanner", script: "Script", automation: "Browser automation", ai_crawler: "AI crawler", ai_agent: "AI agent",
    crawler: "Crawler", browser: "Browser", unknown: "Unknown", none: "No user agent"
  };
  var METHOD_CLASS = { GET: "m-get", HEAD: "m-get", POST: "m-post", PUT: "m-post", PATCH: "m-post", DELETE: "m-del" };
  var CC_RE = /^[A-Z]{2}$/;

  var lastUpdate = Date.now();
  var stopped = false;

  // -- small helpers ---------------------------------------------------------
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
    return node;
  }

  function clear(node) {
    while (node.firstChild) { node.removeChild(node.firstChild); }
  }

  function pick(d) {
    if (!d || typeof d !== "object") { return null; }
    var scopes = [d];
    ["geo", "intel", "location", "abuseipdb"].forEach(function (k) {
      if (d[k] && typeof d[k] === "object" && !Array.isArray(d[k])) { scopes.push(d[k]); }
    });
    for (var i = 1; i < arguments.length; i++) {
      for (var j = 0; j < scopes.length; j++) {
        var v = scopes[j][arguments[i]];
        if (v !== undefined && v !== null && v !== "") { return v; }
      }
    }
    return null;
  }

  function toInt(n) {
    var v = parseInt(n, 10);
    return isNaN(v) ? 0 : v;
  }

  function num(n) {
    return toInt(n).toLocaleString("en-US");
  }

  function band(score) {
    if (score === null || score === undefined || score === "" || typeof score === "boolean") { return "unknown"; }
    var s = parseInt(score, 10);
    if (isNaN(s)) { return "unknown"; }
    if (s >= 75) { return "high"; }
    if (s >= 25) { return "medium"; }
    return "low";
  }

  function pad(n) { return (n < 10 ? "0" : "") + n; }

  function fmtWhen(ts) {
    var t = Number(ts);
    if (!isFinite(t)) { return ""; }
    var d = new Date(t * 1000);
    var clock = pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds());
    if (Math.floor(t / 86400) === Math.floor(Date.now() / 86400000)) { return clock; }
    return d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) + " " + clock;
  }

  function clip(text, n) {
    var s = text === null || text === undefined ? "" : String(text);
    return s.length <= n ? s : s.slice(0, n - 3) + "...";
  }

  function networkText(d) {
    var asn = pick(d, "asn");
    var org = pick(d, "as_org", "isp", "org");
    if (asn && org) { return "AS" + toInt(asn) + " " + org; }
    if (asn) { return "AS" + toInt(asn); }
    return org ? String(org) : "";
  }

  function placeText(d) {
    return [pick(d, "city"), pick(d, "country_name", "country")].filter(Boolean).join(", ");
  }

  function ipHref(ip) {
    return "/console/ip/" + encodeURIComponent(String(ip)).replace(/%3A/gi, ":");
  }

  function ccNode(code) {
    if (typeof code === "string" && CC_RE.test(code)) { return el("span", "cc", code); }
    return el("span", "cc cc-none", "??");
  }

  function scoreNode(score) {
    var b = band(score);
    return el("span", "score b-" + b, b === "unknown" ? "n/a" : toInt(score));
  }

  function getJSON(url) {
    return fetch(url, { credentials: "same-origin", headers: { "Accept": "application/json" },
                        cache: "no-store", redirect: "error" })
      .then(function (r) {
        if (r.status === 404 || r.status === 401 || r.status === 403) {
          var err = new Error("session");
          err.session = true;
          throw err;
        }
        if (!r.ok) { throw new Error("http " + r.status); }
        return r.json();
      });
  }

  function sessionEnded() {
    stopped = true;
    var label = document.getElementById("live-label");
    var live = document.getElementById("live");
    if (label) { label.textContent = "Session ended, reload to sign in again"; }
    if (live) { live.className = "live stale"; }
  }

  // -- the live table ------------------------------------------------------
  function buildRow(r) {
    var ip = String(pick(r, "ip", "src_ip") || "");
    var tr = el("tr");
    tr.setAttribute("data-ip", ip);
    tr.setAttribute("data-id", String(toInt(pick(r, "id"))));
    tr.className = "fresh";

    tr.appendChild(el("td", "mono dim", fmtWhen(pick(r, "ts"))));

    var src = el("td");
    src.appendChild(ccNode(pick(r, "country_code", "cc")));
    src.appendChild(document.createTextNode(" "));
    var a = el("a", "mono ip", ip);
    a.href = ipHref(ip);
    src.appendChild(a);
    src.appendChild(el("div", "dim small org", clip(networkText(r), 48)));
    tr.appendChild(src);

    var req = el("td", "req");
    var method = String(pick(r, "method") || "").slice(0, 16);
    req.appendChild(el("span", "m " + (METHOD_CLASS[method] || "m-other"), method || "?"));
    req.appendChild(document.createTextNode(" "));
    var path = String(pick(r, "path") || "");
    var query = pick(r, "query");
    req.appendChild(el("span", "mono path", clip(path + (query ? "?" + query : ""), 160)));
    tr.appendChild(req);

    var cls = pick(r, "ua_class");
    if (!Object.prototype.hasOwnProperty.call(CLASS_LABELS, cls)) { cls = "unknown"; }
    var client = el("td");
    client.appendChild(el("span", "cl cl-" + cls, CLASS_LABELS[cls]));
    tr.appendChild(client);

    var sc = el("td");
    sc.appendChild(scoreNode(pick(r, "score", "abuse_score", "abuseipdb_score")));
    tr.appendChild(sc);

    var status = toInt(pick(r, "status"));
    tr.appendChild(el("td", "mono " + (status >= 200 && status < 300 ? "ok" : (status >= 500 ? "warn" : "dim")),
                      status || ""));
    return tr;
  }

  function poll(table) {
    if (stopped || document.visibilityState !== "visible") { return; }
    var after = toInt(table.getAttribute("data-after"));
    var extra = table.getAttribute("data-query") || "";
    var url = "/console/api/requests?after=" + after + "&limit=50" + (extra ? "&" + extra : "");
    getJSON(url).then(function (data) {
      var rows = (data && Array.isArray(data.rows)) ? data.rows : [];
      var tbody = table.tBodies[0];
      var max = toInt(table.getAttribute("data-max")) || 100;
      var newest = after;
      for (var i = rows.length - 1; i >= 0; i--) {
        var id = toInt(pick(rows[i], "id"));
        if (id <= after) { continue; }
        tbody.insertBefore(buildRow(rows[i]), tbody.firstChild);
        if (id > newest) { newest = id; }
      }
      while (tbody.rows.length > max) { tbody.deleteRow(tbody.rows.length - 1); }
      if (data && toInt(data.last_id) > newest) { newest = toInt(data.last_id); }
      table.setAttribute("data-after", String(newest));
      if (rows.length) {
        var note = table.parentNode && table.parentNode.nextElementSibling;
        if (note && note.classList.contains("empty")) { note.parentNode.removeChild(note); }
      }
      lastUpdate = Date.now();
      var live = document.getElementById("live");
      if (live) { live.className = "live"; }
    }).catch(function (err) {
      if (err && err.session) { sessionEnded(); return; }
      var live = document.getElementById("live");
      if (live) { live.className = "live stale"; }
    });
  }

  function tickLabel() {
    var label = document.getElementById("live-label");
    if (!label || stopped) { return; }
    var s = Math.max(0, Math.round((Date.now() - lastUpdate) / 1000));
    label.textContent = "Live, updated " + s + " s ago";
  }

  // -- the IP panel ----------------------------------------------------------
  function gaugeNode(score) {
    var b = band(score);
    var filled = b === "unknown" ? 0 : Math.max(0, Math.min(100, toInt(score)));
    var svg = svgEl("svg", { "class": "gauge-svg", viewBox: "0 0 120 70", "aria-hidden": "true" });
    svg.appendChild(svgEl("path", { "class": "g-track", d: "M10 60 A50 50 0 0 1 110 60", pathLength: 100 }));
    svg.appendChild(svgEl("path", { "class": "g-fill b-" + b, d: "M10 60 A50 50 0 0 1 110 60", pathLength: 100,
                                    "stroke-dasharray": filled + " 100" }));
    return svg;
  }

  function firstValue(v) {
    if (Array.isArray(v)) {
      var item = v[0];
      if (Array.isArray(item)) { return item[0]; }
      if (item && typeof item === "object") {
        for (var k in item) {
          if (Object.prototype.hasOwnProperty.call(item, k) && k !== "count" && k !== "n") { return item[k]; }
        }
        return "";
      }
      return item || "";
    }
    return v || "";
  }

  function seenText(p) {
    var count = pick(p, "request_count", "count", "total");
    if (count === null && typeof p.requests === "number") { count = p.requests; }
    var parts = [];
    if (count !== null) { parts.push(num(count) + " requests"); }
    var first = pick(p, "first_seen", "first");
    var last = pick(p, "last_seen", "last");
    if (first) { parts.push("first " + fmtWhen(first)); }
    if (last) { parts.push("last " + fmtWhen(last)); }
    return parts.join(", ");
  }

  function renderPanel(panel, ip, p) {
    clear(panel);
    var head = el("div", "ph");
    head.appendChild(el("h2", "mono", ip));
    head.appendChild(ccNode(pick(p, "country_code", "cc")));
    panel.appendChild(head);

    var score = pick(p, "score", "abuse_score");
    var b = band(score);
    var g = el("div", "gauge");
    g.appendChild(gaugeNode(score));
    var gt = el("div");
    gt.appendChild(el("div", "val b-" + b, b === "unknown" ? "n/a" : toInt(score)));
    gt.appendChild(el("div", "dim small", "AbuseIPDB confidence"));
    g.appendChild(gt);
    panel.appendChild(g);

    var reports = pick(p, "total_reports");
    var place = placeText(p);
    var rows = [
      ["Reports", reports !== null ? num(reports) + " from " + num(pick(p, "distinct_users")) + " users" : "not checked"],
      ["Last reported", pick(p, "last_reported") || ""],
      ["Network", networkText(p)],
      ["Usage", pick(p, "usage_type") || ""],
      ["Location", place ? place + " (approx.)" : "unknown"],
      ["Seen here", seenText(p)],
      ["JA4", String(firstValue(pick(p, "ja4", "ja4s")) || "")]
    ];
    var dl = el("dl");
    rows.forEach(function (row) {
      if (!row[1]) { return; }
      dl.appendChild(el("dt", "", row[0]));
      dl.appendChild(el("dd", "", row[1]));
    });
    panel.appendChild(dl);

    var btns = el("div", "btns");
    var link = el("a", "btn primary", "Full profile");
    link.href = ipHref(ip);
    btns.appendChild(link);
    panel.appendChild(btns);
  }

  function openPanel(panel, row) {
    var ip = row.getAttribute("data-ip");
    if (!ip) { return; }
    var rows = row.parentNode ? row.parentNode.querySelectorAll("tr.sel") : [];
    Array.prototype.forEach.call(rows, function (r) { r.classList.remove("sel"); });
    row.classList.add("sel");
    getJSON("/console/api/ip/" + encodeURIComponent(ip).replace(/%3A/gi, ":"))
      .then(function (p) { renderPanel(panel, ip, p || {}); })
      .catch(function (err) {
        if (err && err.session) { sessionEnded(); return; }
        window.location.href = ipHref(ip);
      });
  }

  function wireRows(table) {
    var panel = document.getElementById("ip-panel");
    table.addEventListener("click", function (ev) {
      var target = ev.target;
      if (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) { return; }
      var row = target && target.closest ? target.closest("tr[data-ip]") : null;
      if (!row) { return; }
      ev.preventDefault();
      if (panel) { openPanel(panel, row); } else { window.location.href = ipHref(row.getAttribute("data-ip")); }
    });
  }

  // -- the stat cards --------------------------------------------------------
  function sparkPoints(values) {
    var vals = (Array.isArray(values) && values.length ? values : [0]).map(toInt);
    if (vals.length === 1) { vals = [vals[0], vals[0]]; }
    var top = Math.max.apply(null, vals) || 1;
    var step = 132 / (vals.length - 1);
    return vals.map(function (v, i) {
      return (Math.round(i * step * 10) / 10) + "," + (Math.round((32 - 3 - (v / top) * 26) * 10) / 10);
    }).join(" ");
  }

  function refreshSummary(stats) {
    if (stopped || document.visibilityState !== "visible") { return; }
    var range = stats.getAttribute("data-range") || "24h";
    getJSON("/console/api/summary?range=" + encodeURIComponent(range)).then(function (s) {
      if (!s || typeof s !== "object") { return; }
      Array.prototype.forEach.call(stats.querySelectorAll("[data-stat]"), function (node) {
        var key = node.getAttribute("data-stat");
        if (Object.prototype.hasOwnProperty.call(s, key)) { node.textContent = num(s[key]); }
      });
      var locked = stats.querySelector("[data-stat-sub='logins_locked']");
      if (locked && Object.prototype.hasOwnProperty.call(s, "logins_locked")) {
        locked.textContent = num(s.logins_locked) + " IPs locked";
      }
      var series = (s.series && typeof s.series === "object") ? s.series : {};
      Array.prototype.forEach.call(stats.querySelectorAll("polyline[data-series]"), function (line) {
        var key = line.getAttribute("data-series");
        if (Array.isArray(series[key])) { line.setAttribute("points", sparkPoints(series[key])); }
      });
    }).catch(function (err) {
      if (err && err.session) { sessionEnded(); }
    });
  }

  // -- start -------------------------------------------------------------
  function start() {
    var table = document.getElementById("live-table");
    if (table) {
      wireRows(table);
      window.setInterval(function () { poll(table); }, POLL_MS);
      window.setInterval(tickLabel, 1000);
      document.addEventListener("visibilitychange", function () {
        if (document.visibilityState === "visible") { poll(table); }
      });
      tickLabel();
    }
    var stats = document.getElementById("stats");
    if (stats) {
      window.setInterval(function () { refreshSummary(stats); }, SUMMARY_MS);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
}());
