/* Threat Brief: reading progress, times, definitions and the archive search.
   The page is complete without this file. */

(function () {
  "use strict";

  var root = document.documentElement;
  function byId(id) { return document.getElementById(id); }
  function all(selector, from) { return Array.prototype.slice.call((from || document).querySelectorAll(selector)); }
  function recall(key, fallback) {
    try { return JSON.parse(localStorage.getItem(key)) || fallback; } catch (e) { return fallback; }
  }
  function remember(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) { /* private window */ }
  }

  /* ── Header and theme ─────────────────────────── */

  var header = byId("site-header");
  var themeColor = document.querySelector('meta[name="theme-color"]');
  function paintTheme() { themeColor.content = root.dataset.theme === "day" ? "#f2f5f9" : "#000000"; }
  paintTheme();
  byId("theme").addEventListener("click", function () {
    var next = root.dataset.theme === "day" ? "night" : "day";
    root.dataset.theme = next;
    try { localStorage.setItem("tb-theme", next); } catch (e) { /* private window */ }
    paintTheme();
    window.dispatchEvent(new Event("themechange"));
  });

  /* ── Times, in the reader's own zone ──────────── */

  var MONTHS = "January February March April May June July August September October November December".split(" ");
  var DAYS = "Sunday Monday Tuesday Wednesday Thursday Friday Saturday".split(" ");

  function ago(date) {
    var minutes = Math.round((Date.now() - date) / 60000);
    if (minutes < 2) return "just now";
    if (minutes < 60) return minutes + " minutes ago";
    var hours = Math.round(minutes / 60);
    if (hours < 24) return hours === 1 ? "1 hour ago" : hours + " hours ago";
    if (hours < 42) return "yesterday";
    return date.getDate() + " " + MONTHS[date.getMonth()];
  }
  function showTimes() {
    all("time[datetime]").forEach(function (el) {
      if (el.id === "today") return;
      var date = new Date(el.getAttribute("datetime"));
      if (isNaN(date)) return;
      el.textContent = ago(date);
      el.title = date.toLocaleString([], { dateStyle: "long", timeStyle: "short" });
    });
  }
  showTimes();
  setInterval(showTimes, 60000);

  // The front page is always the last day of news, so its date is the reader's date.
  var today = byId("today");
  if (today) {
    var built = new Date(today.getAttribute("datetime"));
    if (Date.now() - built < 36 * 3600 * 1000) {
      var now = new Date();
      today.textContent = DAYS[now.getDay()] + " " + now.getDate() + " " + MONTHS[now.getMonth()];
    }
  }

  /* ── Definitions ──────────────────────────────── */

  function setNotes(notes, open) {
    notes.classList.toggle("open", open);
    all('[aria-controls="' + notes.id + '"]').forEach(function (button) {
      if (!button.classList.contains("term")) button.setAttribute("aria-expanded", String(open));
    });
  }
  function light(notes, term) {
    all("[data-term]", notes).forEach(function (entry) {
      entry.classList.toggle("lit", !!term && entry.dataset.term === term);
    });
    all('.term[aria-controls="' + notes.id + '"]').forEach(function (button) {
      button.setAttribute("aria-expanded", String(!!term && button.dataset.term === term));
    });
  }
  document.addEventListener("click", function (event) {
    var button = event.target.closest(".term, .explain");
    if (!button) return;
    var notes = byId(button.getAttribute("aria-controls"));
    if (!notes) return;
    var term = button.dataset.term;
    var same = term && button.getAttribute("aria-expanded") === "true";
    var open = term ? !same : !notes.classList.contains("open");
    setNotes(notes, open);
    light(notes, open ? term : null);
  });

  // Regular readers can clear the margin for good; tapping a word still explains it.
  var notesSwitch = byId("notes-switch");
  if (notesSwitch) {
    var paintNotes = function (hide) {
      root.classList.toggle("no-notes", hide);
      notesSwitch.textContent = hide ? "Show word notes" : "Hide word notes";
    };
    var hidden = recall("tb-no-notes", false);
    notesSwitch.hidden = false;
    paintNotes(hidden);
    notesSwitch.addEventListener("click", function () {
      hidden = !hidden;
      paintNotes(hidden);
      remember("tb-no-notes", hidden);
    });
  }

  /* ── Scroll: header, progress and sections ────── */

  var stories = all(".story[data-words]");
  var marker = byId("marker");
  var rail = all(".rail a").map(function (link) {
    return { link: link, section: byId(link.hash.slice(1)) };
  });
  var seen = recall("tb-seen", {});
  var fresh = 0;

  // Stories read on an earlier visit step back; new ones are counted.
  if (stories.length && Object.keys(seen).length) {
    stories.forEach(function (story) {
      if (seen[story.dataset.id]) story.classList.add("seen"); else fresh++;
    });
    var updated = byId("updated");
    if (updated && fresh < stories.length) {
      var note = document.createElement("span");
      note.className = "new";
      note.textContent = fresh ? fresh + " new since your last visit" : "Nothing new since your last visit";
      updated.after(document.createElement("br"), note);
    }
  }

  var total = stories.reduce(function (sum, story) { return sum + Number(story.dataset.words); }, 0);
  var shown = -1, saveTimer;

  // Lit part of a disc, from a thin crescent to full, like a moon phase.
  function phase(part) {
    var r = 7.2, c = 12;
    if (part <= 0.01) return "";
    if (part >= 0.995) return "M12 " + (c - r) + "A" + r + " " + r + " 0 1 1 11.99 " + (c - r) + "Z";
    var bulge = Math.abs(1 - 2 * part) * r;
    return "M" + c + " " + (c - r) + "A" + r + " " + r + " 0 0 1 " + c + " " + (c + r) +
      "A" + bulge.toFixed(2) + " " + r + " 0 0 " + (part < 0.5 ? 0 : 1) + " " + c + " " + (c - r) + "Z";
  }

  function onScroll() {
    header.classList.toggle("solid", window.scrollY > 24);
    if (!marker) return;
    var line = window.innerHeight * 0.55, read = 0, changed = false;
    stories.forEach(function (story) {
      var box = story.getBoundingClientRect(), words = Number(story.dataset.words);
      if (box.bottom <= line) {
        read += words;
        if (!seen[story.dataset.id]) { seen[story.dataset.id] = Date.now(); changed = true; }
      } else if (box.top < line) {
        read += words * ((line - box.top) / box.height);
      }
    });
    var part = total ? read / total : 0, step = Math.round(part * 100);
    if (step !== shown) {
      shown = step;
      marker.querySelector(".daylight").setAttribute("d", phase(part));
      var left = Math.max(part >= 0.995 ? 0 : 1, Math.ceil(Number(marker.dataset.minutes) * (1 - part)));
      byId("minutes-left").textContent = left ? left + " min" : "All read";
      marker.classList.toggle("done", left === 0);
    }
    rail.forEach(function (item, index) {
      if (!item.section) return;
      var box = item.section.getBoundingClientRect(), next = rail[index + 1];
      var here = box.top < line && (!next || !next.section || next.section.getBoundingClientRect().top >= line);
      item.link.classList.toggle("here", here && box.bottom > 100);
      item.link.classList.toggle("past", !here && box.bottom <= line);
    });
    if (changed) {
      clearTimeout(saveTimer);
      saveTimer = setTimeout(function () {
        // Keep the last few weeks only.
        var limit = Date.now() - 21 * 864e5;
        Object.keys(seen).forEach(function (id) { if (seen[id] < limit) delete seen[id]; });
        remember("tb-seen", seen);
      }, 400);
    }
  }
  var waiting = false;
  function schedule() {
    if (waiting) return;
    waiting = true;
    requestAnimationFrame(function () { waiting = false; onScroll(); });
  }
  window.addEventListener("scroll", schedule, { passive: true });
  window.addEventListener("resize", schedule);
  onScroll();

  var end = byId("end");
  if (end && window.IntersectionObserver) {
    new IntersectionObserver(function (entries) {
      end.classList.toggle("reached", entries[0].isIntersecting);
    }, { threshold: 0.25 }).observe(end);
  }

  /* ── Archive search ───────────────────────────── */

  var query = byId("q");
  if (query) {
    var topic = byId("topic"), attacked = byId("attacked"), result = byId("result"), nothing = byId("nothing");
    var days = all(".day").map(function (day) {
      return { el: day, entries: all(".entry", day).map(function (entry) {
        return { el: entry, topic: entry.dataset.topic, attacked: "attacked" in entry.dataset,
          text: (entry.textContent + " " + entry.dataset.find).toLowerCase() };
      }) };
    });
    var filter = function () {
      var words = query.value.toLowerCase().split(/\s+/).filter(Boolean), count = 0;
      var hot = attacked.getAttribute("aria-pressed") === "true";
      days.forEach(function (day) {
        var any = false;
        day.entries.forEach(function (entry) {
          var show = (!topic.value || entry.topic === topic.value) && (!hot || entry.attacked) &&
            words.every(function (word) { return entry.text.indexOf(word) !== -1; });
          entry.el.hidden = !show;
          if (show) { any = true; count++; }
        });
        day.el.hidden = !any;
      });
      var active = words.length || topic.value || hot;
      result.textContent = active ? count + (count === 1 ? " story" : " stories") : "";
      nothing.hidden = count > 0;
      var params = new URLSearchParams();
      if (query.value.trim()) params.set("q", query.value.trim());
      if (topic.value) params.set("topic", topic.value);
      if (hot) params.set("attacked", "1");
      try { history.replaceState(null, "", params.toString() ? "?" + params : location.pathname); } catch (e) { /* opened as a file */ }
    };
    var start = new URLSearchParams(location.search);
    query.value = start.get("q") || "";
    topic.value = start.get("topic") || "";
    attacked.setAttribute("aria-pressed", String(start.get("attacked") === "1"));
    query.addEventListener("input", filter);
    topic.addEventListener("change", filter);
    attacked.addEventListener("click", function () {
      attacked.setAttribute("aria-pressed", String(attacked.getAttribute("aria-pressed") !== "true"));
      filter();
    });
    byId("tools").addEventListener("submit", function (event) { event.preventDefault(); query.blur(); });
    filter();
  }
})();
