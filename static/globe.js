/* The planet on the front page: land as fine dots, dawn on the rim, and one
   light for each place in today's brief, in the colour of its news. No library.
   It pauses when out of sight, and stays still for readers who prefer less
   motion. Land outline: Natural Earth (public domain). */

(function () {
  "use strict";

  var root = document.documentElement;
  var sky = document.getElementById("sky"), canvas = document.getElementById("globe");
  var data = document.getElementById("globe-places");
  if (!canvas || !sky || !data || !canvas.getContext) return;

  var COUNT = 15000;
  var MASK = "AAAAAAAAABACwkJAAAhJIQskJIUEhIAUEDICgkrAABk6AAdgaIAMnJEjM3EEDsTY+f//M/Ni5tnM2oltefPZW0t7eWstraWltbS0ltby0lpaSltra2ktTf7/2tv5fztr/+Wt/P2Vt/P2Vtbu21t5eytn9++trN2Vs/L3VubOz0h5OysrZe6kjJyT03J3VnbOzGm5OyMrZ+6k7JyR03NzQn7OzOmZOSEnZ+bE/JyZkzNzQm7Pzen5OTE35+bk3Jyb03NzWm7Pzen5OTU35+bk3Jyb03Nzek7Ozck5OTU35+bUnJyb03Nzam7Ozek5OTW35+bUnJya03Nyak7Ozak5OTWj4+bUnJybU3Nzak7Gzeg5OTWj5ubUnIyZUXNyakbGyeg5PTWj5uTEjI6RkXN6akbFyYg5NTen5uTEjIqREXNqQk7FyYkZNScnZ+TEnIqTEzNqQk7Myak5NScnZ9SEnIoRE3NqRkzOyQk5FSMmZtSEnIgRE3NqRkbNyAkZMSOmZsSEjJ6RUzJyRkzNiQkZPSOmZvSEiJoREzJ6QkzN6AkZNSOmZNSEmJpRUzJqQkzJqCkZNSemZNSEmJJTUzJqSkzJqCk5NaWm5NSEmJJTU3JqSkzJKSg5JaWk5JSUmJJTU3JqSknJKSgxJaWk5JSUkpJTUmJqTknJKSgxJaWkZJSUkpJTUmJqTknJKSg1JaWkRBSUkpJTUGoKTknBKSglBaWkZJSUkoJTUGoKTkmBKSklBaWkVJSUkgJTUkoKSknBqSklBaSkVNCUkgJTUkoKSEmhISElBaSk0FSQmgJDQkoqSEmhICAlBaak1BSQmkJDQkoKSEmhICA1FYaE1BSQmkJDQGoKCEmhoCA1BYWA1BQQkkJDQGoKCEmpICA1hYWA1BAQkkJBQGoKCEEpICA0hYSA1BQQikJAQGgKC0EpISAUhYSA1BQQgkJCQCgKCQEpISAUhYSAFBAQglJCQCgKCQEpoCAUhYSAEBAQglJAQCgKCQEpqCgEhYSAkBAQAlJCQSgKCQEhoSAEhISCEFAQAlJSQCgoCQUhoSAUpISCEFAWClJSQQgoCQUhoCgElISCEFASClJCQQgoCQUhoCAElISCEFASCkJQQQAoCUUBoCAUlISCAFCQikpQQQgoCAUBoCAQFKCCAFCQigpAQQAoCAUBoCAUFaCCAFCQCgpAQSAqAAUBoCgUFaCCAFSACgpAQSAqQAUBqAAUFYCCQFSAigJAUSgqQAWBqAAUFICCQFSACgpAASgqAAWBqAgUFYACUFSACgpBESgoQgWFqAgUBYACUFSACgpRASgoAkWEqAgUFYECUlCECgpBASgqAgWEoAgUFIMCUlCECohBASkoAgWEoAAUEIMCUlAECohBESkoBgWEoAAUEIMCUlCECghBASgoRgWkoAgUEaMCUlAECghRASggBAWkoAAUEIMCUFAECohBASggBAWkoAAUEIMCUFQACkhBASggBAWgoAAUEIICUFAACkhBASggBAWgoAgUEIICUEAIikBBASggBEWgoAAUgYICUEAIikJBESgiBQWgoAAUhYICUEQICkBBESgCBQWgiAAUhYIiUEQIikBRESgKBQegiAAUgaIiUFQCikCRESgKBUWgiAAUgSIiUBQCikARASgCRUSgqAAUgSIiUBQKikARASgCRUSgKAQUgSIiUASKiEBRASoCRUSgKAQVgSIiUASKiEBRACoCRUSgCBQRgSIgVASKiEBRACoCRUCoCBQRgaIgVASKgEARKCoCRUCoCBQBgaIgVASKgEARKCICRUCoCBQBgSIgRASKgFARKAICRUCoCBQBgSJgRASKgFARKAICRUCICBQBgSJABASKgBARKAICRcCICBQBgSJQBASKgBARKAICRYAICBQBISJQBAQKgBEQKAICRIAICBQAISJQAAQKABEQKAACRIAICBQAIyBQAAQIAAEQIABCAIAACBAAAiBAAAQAAAEQIAAGAIAACBAAAiBAAAQAAAEQIAAEAIAACAAAAiBAAAgAAIEAAAAEAIAAAAAAAgEAAAgAAAEAAAAEAAAAEAAAAgAAAAgAAAAQAAAEAAAAAAAAAgAAAAgEAAAAAAAEAAAAEAgAAAAAAAgAAAAgEAAEAAAAEAAAAAAgAAgAAAAgAAAAAAAAEAAAAEAAAAgAAAAgAAAAAAAAEAAAAEAAAAAAAAAgAAAAgAAAAAAAAEAAAAAAAAAAAAAAgAAAAAAAAEAAAAAAAAAAAAAAgAAAAAAAAEAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

  var context = canvas.getContext("2d");
  var hero = canvas.parentElement;
  var words = hero.querySelector(".hero-text");
  var label = document.getElementById("globe-label");
  var places = JSON.parse(data.textContent);
  var heat = Math.min(1, Number(canvas.dataset.attacks || 0) / 4);
  var still = window.matchMedia("(prefers-reduced-motion: reduce)");
  var RAD = Math.PI / 180;

  // Pixels drawn per CSS pixel, from full detail to the least that still looks right.
  var DETAIL = [2, 1.5, 1], level = 0, times = [];
  try {
    var known = JSON.parse(localStorage.getItem("tb-globe"));
    if (known && known.until > Date.now()) level = known.level;
  } catch (e) { /* storage is blocked */ }

  /* ── Points on the sphere ─────────────────────── */

  function unit(lat, lon) {
    var c = Math.cos(lat * RAD);
    return [c * Math.sin(lon * RAD), Math.sin(lat * RAD), c * Math.cos(lon * RAD)];
  }

  // The dots sit on an even spiral, so the mask only needs one bit per dot.
  var land = [];
  function findLand() {
    var bits = atob(MASK), golden = Math.PI * (3 - Math.sqrt(5)), out = [];
    for (var i = 0; i < COUNT; i++) {
      if (!(bits.charCodeAt(i >> 3) & (1 << (i & 7)))) continue;
      var y = 1 - (2 * (i + 0.5)) / COUNT, r = Math.sqrt(1 - y * y), a = i * golden;
      out.push(r * Math.sin(a), y, r * Math.cos(a));
    }
    return new Float32Array(out);
  }

  places.forEach(function (place) { place.point = unit(place.at[0], place.at[1]); });

  /* ── Size and light ───────────────────────────── */

  var width = 0, height = 0, scale = 1, radius = 0, centerX = 0, centerY = 0;
  var moving = { left: 0, top: 0, width: 0, height: 0, ratio: 1 };  // where the globe canvas sits in the hero
  var sun = normal([0.62, 0.7, -0.34]);  // behind the planet, up and to the right
  var colors = {};

  function normal(v) {
    var l = Math.hypot(v[0], v[1], v[2]);
    return [v[0] / l, v[1] / l, v[2] / l];
  }

  function rgba(c, a) { return "rgba(" + c[0] + "," + c[1] + "," + c[2] + "," + a + ")"; }

  // Lights use the page's own colours for each kind of news.
  function pageColor(name) {
    var hex = getComputedStyle(root).getPropertyValue("--" + name).trim();
    return [1, 3, 5].map(function (i) { return parseInt(hex.slice(i, i + 2), 16) || 0; });
  }

  function readColors() {
    sprites = {};
    colors = root.dataset.theme === "light" ? { dot: [58, 78, 104], base: 0.34, lit: 0.3 } : { dot: [168, 190, 220], base: 0.2, lit: 0.8 };
  }

  function layout() {
    var box = hero.getBoundingClientRect();
    width = box.width; height = box.height;
    scale = Math.min(window.devicePixelRatio || 1, width > 1500 ? 1.5 : 2);
    if (width >= 900) {
      radius = Math.min(height * 0.56, width * 0.31);
      centerX = Math.min(width * 0.745, width / 2 + 430);
      centerY = height * 0.62;
    } else {
      radius = Math.max(width * 0.66, 230);
      centerX = width * 0.56;
      // Rise as high as the text above allows, and never behind it.
      centerY = Math.max(height - radius * 0.42, words.getBoundingClientRect().bottom - box.top + 28 + radius);
    }
    var flat = Math.hypot(sun[0], sun[1]);
    placePlanet(sky, centerX, centerY, radius, radius, sun[0] / flat, -sun[1] / flat);
    placeHorizon();
    fitGlobe();
  }

  /* The planet and its light are drawn by style.css from these numbers: the centre, the radius,
     how far the light reaches, and the point on the rim (in the direction dx, dy) where the sun is. */
  function placePlanet(planet, x, y, r, reach, dx, dy) {
    var numbers = { x: x, y: y, r: r, reach: reach, "sun-x": x + dx * r, "sun-y": y + dy * r };
    Object.keys(numbers).forEach(function (name) { planet.style.setProperty("--" + name, numbers[name].toFixed(1) + "px"); });
    planet.style.setProperty("--heat", heat);
  }

  // The end of the page: the same planet, close up, with the sun straight ahead.
  var horizon = document.getElementById("horizon");
  function placeHorizon() {
    if (!horizon) return;
    var w = horizon.offsetWidth, r = Math.max(w * 1.05, 900);
    placePlanet(horizon, w / 2, 150 + r, r, 430, 0, -1);
  }

  // What moves is drawn on a canvas that covers the planet and nothing else.
  function fitGlobe() {
    var edge = 36;  // room for the glow of a light on the rim
    moving.left = Math.max(0, Math.floor(centerX - radius - edge));
    moving.top = Math.max(0, Math.floor(centerY - radius - edge));
    moving.width = Math.min(width, Math.ceil(centerX + radius + edge)) - moving.left;
    moving.height = Math.min(height, Math.ceil(centerY + radius + edge)) - moving.top;
    moving.ratio = level < DETAIL.length ? Math.min(scale, DETAIL[level]) : scale;  // at rest it is drawn once, so in full
    canvas.style.width = moving.width + "px"; canvas.style.height = moving.height + "px";
    canvas.width = Math.round(moving.width * moving.ratio); canvas.height = Math.round(moving.height * moving.ratio);
    canvas.style.transform = "translate(" + moving.left + "px," + moving.top + "px)";
  }

  /* ── Lights for places ────────────────────────── */

  var sprites = {};
  function sprite(tone) {
    if (sprites[tone]) return sprites[tone];
    var color = pageColor(tone), s = document.createElement("canvas"); s.width = s.height = 96;
    var c = s.getContext("2d"), g = c.createRadialGradient(48, 48, 0, 48, 48, 48);
    g.addColorStop(0, rgba([255, 255, 255], 1));
    g.addColorStop(0.09, rgba(color, 0.95));
    g.addColorStop(0.26, rgba(color, 0.32));
    g.addColorStop(1, rgba(color, 0));
    c.fillStyle = g; c.fillRect(0, 0, 96, 96);
    return (sprites[tone] = s);
  }

  /* ── Drawing ──────────────────────────────────── */

  var spin = 0, tilt = 0.34, speed = 0, chosen = null, held = null;
  var LEVELS = 7, buckets = [];

  function draw(time) {
    var sinS = Math.sin(spin), cosS = Math.cos(spin), sinT = Math.sin(tilt), cosT = Math.cos(tilt);
    var ratio = moving.ratio;
    context.setTransform(1, 0, 0, 1, 0, 0);
    context.clearRect(0, 0, canvas.width, canvas.height);
    context.setTransform(ratio, 0, 0, ratio, -moving.left * ratio, -moving.top * ratio);

    for (var b = 0; b < LEVELS; b++) buckets[b] = [];
    for (var i = 0; i < land.length; i += 3) {
      var x = land[i] * cosS + land[i + 2] * sinS;
      var z0 = land[i + 2] * cosS - land[i] * sinS;
      var y = land[i + 1] * cosT - z0 * sinT;
      var z = land[i + 1] * sinT + z0 * cosT;
      if (z < 0.02) continue;
      var light = Math.max(0, x * sun[0] + y * sun[1] + z * sun[2]);
      var near = Math.max(0, x * 0.62 + y * 0.7);  // a little sky glow past the terminator
      var alpha = (colors.base + colors.lit * Math.min(1, light * 2.4 + near * near * 0.42)) * Math.min(1, z * 2.6);
      var dotX = centerX + x * radius, dotY = centerY - y * radius;
      if (dotX > quiet.left && dotX < quiet.right && dotY > quiet.top && dotY < quiet.bottom) alpha *= 0.3;  // under the label
      buckets[Math.min(LEVELS - 1, Math.floor(alpha * LEVELS))].push(dotX, dotY, 0.75 + z * 0.55);
    }
    var unitSize = radius / 420;
    for (b = 0; b < LEVELS; b++) {
      var list = buckets[b];
      if (!list.length) continue;
      context.fillStyle = rgba(colors.dot, ((b + 0.6) / LEVELS).toFixed(2));
      context.beginPath();
      for (var j = 0; j < list.length; j += 3) {
        var size = Math.max(0.7, list[j + 2] * unitSize);
        context.moveTo(list[j] + size, list[j + 1]);
        context.arc(list[j], list[j + 1], size, 0, 6.2832);
      }
      context.fill();
    }

    places.forEach(function (place, index) {
      var p = place.point;
      var px = p[0] * cosS + p[2] * sinS, pz0 = p[2] * cosS - p[0] * sinS;
      var py = p[1] * cosT - pz0 * sinT, pz = p[1] * sinT + pz0 * cosT;
      place.x = centerX + px * radius; place.y = centerY - py * radius; place.z = pz;
      if (pz < 0.04) return;
      var beat = place.alert && !still.matches ? 1 + 0.16 * Math.sin(time / 520 + index) : 1;
      var glow = (13 + 5 * Math.sqrt(place.count)) * (place === chosen ? 1.5 : 1) * beat * Math.min(1, 0.45 + pz);
      context.globalAlpha = Math.min(1, pz * 3);
      context.drawImage(sprite(place.tone), place.x - glow, place.y - glow, glow * 2, glow * 2);
      context.globalAlpha = 1;
    });
    placeLabel();
  }

  /* ── The label follows whichever place is in view ─ */

  function best() {
    if (held && held.z > 0.1) return held;
    var top = null, score = 0;
    places.forEach(function (place) {
      var inside = place.x > 24 && place.x < width - 24 && place.y > 80 && place.y < height - 40;
      if (place.z < 0.35 || !inside) return;
      var s = place.z + (place === chosen ? 0.16 : 0) + Math.min(place.count, 4) * 0.02 + (place.alert ? 0.06 : 0);
      if (s > score) { score = s; top = place; }
    });
    return top;
  }

  // The label's size is measured once per place, because measuring in every frame is slow.
  // "quiet" is the space it covers, where the dots step back so the words stay readable.
  var labelWidth = 0, labelHeight = 0, quiet = { left: 0, right: 0, top: 0, bottom: 0 };
  function placeLabel() {
    if (!label) return;
    var next = best();
    if (next !== chosen) {
      chosen = next;
      label.classList.toggle("on", !!chosen);
      if (chosen) {
        label.querySelector("b").textContent = chosen.name;
        label.querySelector("span").textContent = chosen.title;
        label.href = "#" + chosen.story;
        label.dataset.tone = chosen.tone;
        labelWidth = label.offsetWidth; labelHeight = label.offsetHeight;
      }
    }
    if (chosen) {
      var w = labelWidth, below = width < 700, left = chosen.x + 18, top = chosen.y - 14;
      var flip = !below && left + w > width - 12;
      if (flip) left = chosen.x - w - 18;
      if (below) { left = Math.max(16, Math.min(width - w - 16, chosen.x - w / 2)); top = chosen.y + 16; }
      label.classList.toggle("flip", flip);
      label.classList.toggle("below", below);
      label.style.transform = "translate(" + Math.round(left) + "px," + Math.round(top) + "px)";
      quiet.left = left - 4; quiet.right = left + w + 4; quiet.top = top - 2; quiet.bottom = top + labelHeight + 2;
    } else quiet.right = quiet.left;
  }

  /* ── Motion ───────────────────────────────────── */

  var running = false, visible = true, last = 0, IDLE = 0.021;  // radians per second

  function frame(time) {
    if (!running) return;
    var took = time - last, step = Math.min(0.05, took / 1000);
    last = time;
    requestAnimationFrame(frame);
    // The page needs the time more while it scrolls or changes theme. At this speed nobody sees the pause.
    if (time < scrolledUntil || root.classList.contains("theme-reveal")) { times.length = 0; return; }
    if (judge(took)) return;
    if (!dragging) {
      if (Math.abs(speed) > IDLE * 1.05) speed *= Math.pow(0.12, step); else speed = held ? 0 : -IDLE;
      spin += speed * step;
    }
    draw(time);
  }

  function update() {
    var go = visible && !document.hidden && !still.matches && level < DETAIL.length;
    if (go && !running) { running = true; last = performance.now(); times.length = 0; requestAnimationFrame(frame); }
    if (!go) { running = false; draw(0); }
  }

  var scrolledUntil = 0, settled = performance.now() + 2000;
  window.addEventListener("scroll", function () { scrolledUntil = performance.now() + 120; }, { passive: true });

  /* Every frame is timed. A device that cannot hold 30 a second gets a globe with less detail, and
     if that is not enough the globe rests, because a still planet is better than a stuttering one.
     The answer is kept for two weeks, so the next visit starts right. */
  function judge(took) {
    // A page that is still loading, or a return from another tab, says nothing about the globe.
    if (took > 250 || last < settled) { times.length = 0; return false; }
    if (times.push(took) < 24) return false;
    var sorted = times.slice().sort(function (a, b) { return a - b; }), usual = sorted[12];
    times.length = 0;
    if (sorted[20] <= 36) return false;  // fine unless four frames in 24 fall below 30 a second
    level = Math.min(DETAIL.length, level + (usual > 40 ? 2 : 1));
    try { localStorage.setItem("tb-globe", JSON.stringify({ level: level, until: Date.now() + 14 * 864e5 })); } catch (e) { /* private window */ }
    fitGlobe();
    if (level === DETAIL.length) { update(); return true; }
    return false;
  }

  /* Drag to turn. Vertical swipes still scroll the page. */
  var dragging = false, startX = 0, startSpin = 0, moved = 0, lastX = 0, lastTime = 0;
  hero.addEventListener("pointerdown", function (e) {
    if (level === DETAIL.length || e.target.closest("a, button") || Math.hypot(e.clientX - rect().left - centerX, e.clientY - rect().top - centerY) > radius) return;
    dragging = true; startX = lastX = e.clientX; startSpin = spin; moved = 0; lastTime = e.timeStamp; speed = 0;
    if (e.pointerType === "mouse") { e.preventDefault(); hero.setPointerCapture(e.pointerId); }
    hero.classList.add("turning");
  });
  function rect() { return hero.getBoundingClientRect(); }
  hero.addEventListener("pointermove", function (e) {
    if (dragging) {
      moved = Math.max(moved, Math.abs(e.clientX - startX));
      spin = startSpin + (e.clientX - startX) / radius;
      var dt = Math.max(8, e.timeStamp - lastTime) / 1000;
      speed = Math.max(-3, Math.min(3, (e.clientX - lastX) / radius / dt));
      lastX = e.clientX; lastTime = e.timeStamp;
      if (still.matches) draw(0);
      return;
    }
    if (e.pointerType !== "mouse") return;
    var hit = nearest(e);
    if (hit !== held) { held = hit; hero.style.cursor = hit ? "pointer" : ""; if (still.matches) draw(0); }
  });
  ["pointerup", "pointercancel"].forEach(function (type) {
    hero.addEventListener(type, function (e) {
      if (!dragging) return;
      dragging = false; hero.classList.remove("turning");
      if (type === "pointerup" && moved < 6) {
        var hit = nearest(e);
        if (hit) location.hash = hit.story;
      }
    });
  });
  function nearest(e) {
    var r = rect(), x = e.clientX - r.left, y = e.clientY - r.top, found = null, reach = 24;
    places.forEach(function (place) {
      var d = Math.hypot(place.x - x, place.y - y);
      if (place.z > 0.05 && d < reach) { reach = d; found = place; }
    });
    return found;
  }

  /* ── Start ────────────────────────────────────── */

  function start() {
    land = findLand();
    // Open on the busiest place, so the first thing you see is news.
    var first = places[0] || { at: [20, 10] };
    spin = -first.at[1] * RAD - 0.12;
    readColors();
    layout();
    draw(0);
    sky.classList.add("ready");
    canvas.classList.add("ready");

    new IntersectionObserver(function (entries) {
      visible = entries[0].isIntersecting; update();
    }).observe(hero);
    document.addEventListener("visibilitychange", update);
    still.addEventListener("change", update);
    window.addEventListener("themechange", function () { readColors(); draw(performance.now()); });

    // Wait for a resize to settle instead of redrawing at every step of it.
    function sizes() { return [hero.offsetWidth, hero.offsetHeight, words.offsetHeight].join(); }
    var pending, before = sizes();
    var resized = new ResizeObserver(function () {
      if (sizes() === before) return;
      before = sizes();
      clearTimeout(pending);
      pending = setTimeout(function () { layout(); draw(performance.now()); }, 120);
    });
    resized.observe(hero);
    resized.observe(words);
  }

  // Pages fade into each other for 280 ms. Setting up waits for that, so it never disturbs it.
  requestAnimationFrame(function () { setTimeout(start, 320); });
})();
