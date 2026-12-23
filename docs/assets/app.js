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

  /* ── Dark and light ───────────────────────────────
     Works like the switch on gurumanie-singh.github.io: the new theme fills the page
     as a circle growing out of the button. Browsers without view transitions, and
     readers who prefer less motion, get a plain change. */

  var themeButton = byId("theme");
  var themeColor = document.querySelector('meta[name="theme-color"]');
  var calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  var deviceIsLight = window.matchMedia("(prefers-color-scheme: light)");

  function showTheme() {
    var light = root.dataset.theme === "light";
    themeColor.content = light ? "#f2f5f9" : "#000000";
    themeButton.setAttribute("aria-label", light ? "Switch to dark theme" : "Switch to light theme");
  }
  function setTheme(theme) {
    root.dataset.theme = theme;
    showTheme();
    window.dispatchEvent(new Event("themechange"));
  }
  function flip() {
    var next = root.dataset.theme === "light" ? "dark" : "light";
    setTheme(next);
    try { localStorage.setItem("theme", next); } catch (e) { /* private window */ }
  }
  var reveal = null;
  themeButton.addEventListener("click", function () {
    if (!document.startViewTransition || calm.matches) { flip(); return; }
    var box = themeButton.getBoundingClientRect();
    var x = box.left + box.width / 2, y = box.top + box.height / 2;
    root.style.setProperty("--reveal-x", x + "px");
    root.style.setProperty("--reveal-y", y + "px");
    root.style.setProperty("--reveal-r", Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y)) + "px");
    root.classList.add("theme-reveal");
    var mine = reveal = document.startViewTransition(flip);
    mine.ready.catch(function () { /* skipped by a second tap or a hidden tab */ });
    mine.finished.finally(function () { if (reveal === mine) root.classList.remove("theme-reveal"); });
  });
  // Until the reader chooses, follow the device.
  deviceIsLight.addEventListener("change", function () {
    try { if (localStorage.getItem("theme")) return; } catch (e) { /* storage is blocked */ }
    setTheme(deviceIsLight.matches ? "light" : "dark");
  });
  showTheme();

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

  var header = byId("site-header");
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

  // Where everything is on the page. Scrolling only compares numbers, so it never waits for layout.
  var spots = [];
  function measure() {
    var offset = window.scrollY;
    function spot(el) { var box = el.getBoundingClientRect(); return { top: box.top + offset, bottom: box.bottom + offset }; }
    spots = stories.map(function (story) {
      var at = spot(story);
      at.id = story.dataset.id; at.words = Number(story.dataset.words);
      return at;
    });
    rail.forEach(function (item) { if (item.section) item.at = spot(item.section); });
  }

  function onScroll() {
    header.classList.toggle("solid", window.scrollY > 24);
    if (!marker) return;
    var line = window.scrollY + window.innerHeight * 0.55, read = 0, changed = false;
    spots.forEach(function (at) {
      if (at.bottom <= line) {
        read += at.words;
        if (!seen[at.id]) { seen[at.id] = Date.now(); changed = true; }
      } else if (at.top < line) {
        read += at.words * ((line - at.top) / (at.bottom - at.top));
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
      if (!item.at) return;
      var next = rail[index + 1];
      var here = item.at.top < line && (!next || !next.at || next.at.top >= line);
      item.link.classList.toggle("here", here && item.at.bottom > window.scrollY + 100);
      item.link.classList.toggle("past", !here && item.at.bottom <= line);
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
  measure();
  onScroll();
  // Anything that moves the stories (a new width, a font arriving, a definition opening) is measured again.
  var brief = byId("brief");
  if (brief && window.ResizeObserver) {
    new ResizeObserver(function () { measure(); schedule(); }).observe(brief);
  }
  window.addEventListener("resize", function () { measure(); schedule(); });

  var end = byId("end");
  if (end && window.IntersectionObserver) {
    new IntersectionObserver(function (entries) {
      end.classList.toggle("reached", entries[0].isIntersecting);
    }, { threshold: 0.25 }).observe(end);
  }

  /* ── The front page's old redirect ────────────────
     Until December 2026 this address sent everybody on to forfriendsake.com, for good. A browser
     that saved that never asks for the front page again, but it does open the other pages.
     Asking for a fresh copy from one of those, once, replaces what it saved. Not needed after 2027. */

  var front = new URL(".", document.querySelector(".wordmark").href).href;
  if (location.href.split(/[?#]/)[0] !== front && !recall("tb-front", false)) {
    fetch(front, { cache: "reload" }).then(function () { remember("tb-front", true); }, function () { /* offline */ });
  }

  /* ── Archive search ───────────────────────────── */

  var query = byId("q");
  if (query) {
    var topic = byId("topic"), attacked = byId("attacked"), result = byId("result"), nothing = byId("nothing");
    // Read from the page the first time somebody searches, not while the page is still arriving.
    var days = null;
    var readDays = function () {
      return all(".day").map(function (day) {
        return { el: day, entries: all(".entry", day).map(function (entry) {
          return { el: entry, topic: entry.dataset.topic, attacked: "attacked" in entry.dataset,
            text: (entry.textContent + " " + entry.dataset.find).toLowerCase() };
        }) };
      });
    };
    var filter = function () {
      days = days || readDays();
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
    if (location.search) filter();
  }
})();
