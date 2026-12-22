/* The planet on the front page: land as fine dots, dawn on the rim, and one
   light for each place in today's brief. Warm lights mark flaws under attack.
   No library. It pauses when out of sight, and stays still for readers who
   prefer less motion. Land outline: Natural Earth (public domain). */

(function () {
  "use strict";

  var canvas = document.getElementById("globe");
  var data = document.getElementById("globe-places");
  if (!canvas || !data || !canvas.getContext) return;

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

  /* ── Points on the sphere ─────────────────────── */

  function unit(lat, lon) {
    var c = Math.cos(lat * RAD);
    return [c * Math.sin(lon * RAD), Math.sin(lat * RAD), c * Math.cos(lon * RAD)];
  }

  // The dots sit on an even spiral, so the mask only needs one bit per dot.
  var land = (function () {
    var bits = atob(MASK), golden = Math.PI * (3 - Math.sqrt(5)), out = [];
    for (var i = 0; i < COUNT; i++) {
      if (!(bits.charCodeAt(i >> 3) & (1 << (i & 7)))) continue;
      var y = 1 - (2 * (i + 0.5)) / COUNT, r = Math.sqrt(1 - y * y), a = i * golden;
      out.push(r * Math.sin(a), y, r * Math.cos(a));
    }
    return new Float32Array(out);
  })();

  places.forEach(function (place) { place.point = unit(place.at[0], place.at[1]); });

  /* ── Size and light ───────────────────────────── */

  var width = 0, height = 0, scale = 1, radius = 0, centerX = 0, centerY = 0;
  var backdrop = document.createElement("canvas");
  var sun = normal([0.62, 0.7, -0.34]);  // behind the planet, up and to the right
  var colors = {};

  function normal(v) {
    var l = Math.hypot(v[0], v[1], v[2]);
    return [v[0] / l, v[1] / l, v[2] / l];
  }

  function mix(a, b, t) {
    return a.map(function (v, i) { return Math.round(v + (b[i] - v) * t); });
  }

  function rgba(c, a) { return "rgba(" + c[0] + "," + c[1] + "," + c[2] + "," + a + ")"; }

  function readColors() {
    var day = document.documentElement.dataset.theme === "day";
    colors = day ? {
      body: ["#e3ebf4", "#f3f7fb"], dot: [58, 78, 104], dotBase: 0.34, dotLight: 0.3,
      core: [255, 255, 255], warm: mix([255, 214, 170], [255, 140, 96], heat), sky: [120, 164, 220],
      glow: 0.55, quiet: [38, 98, 176], alert: [214, 62, 30]
    } : {
      body: ["#070b12", "#000000"], dot: [168, 190, 220], dotBase: 0.2, dotLight: 0.8,
      core: [255, 247, 236], warm: mix([255, 196, 140], [255, 104, 62], heat), sky: [72, 128, 224],
      glow: 1, quiet: [255, 226, 178], alert: [255, 107, 74]
    };
  }

  function layout() {
    var box = hero.getBoundingClientRect();
    width = box.width; height = box.height;
    scale = Math.min(window.devicePixelRatio || 1, width > 1500 ? 1.5 : 2);
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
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
    paintBackdrop();
  }

  // Sky, rim and body never change between frames, so they are drawn once.
  function paintBackdrop() {
    readColors();
    backdrop.width = canvas.width; backdrop.height = canvas.height;
    var flat = Math.hypot(sun[0], sun[1]);
    paintPlanet(backdrop, scale, width, height, centerX, centerY, radius, sun[0] / flat, -sun[1] / flat, 1);
  }

  /* A planet with the sun just behind its edge, at the direction (dx, dy).
     spread narrows the light when the planet is drawn much larger than the page. */
  function paintPlanet(target, ratio, w, h, cx, cy, r, dx, dy, spread) {
    var main = target.getContext("2d");
    main.setTransform(ratio, 0, 0, ratio, 0, 0);
    main.clearRect(0, 0, w, h);
    var hotX = cx + dx * r, hotY = cy + dy * r, reach = r * spread;
    var layer = document.createElement("canvas");
    layer.width = target.width; layer.height = target.height;
    var c = layer.getContext("2d");
    c.setTransform(ratio, 0, 0, ratio, 0, 0);

    // One ring of air, kept only near the sunrise and gone on the far side.
    function air(color, thickness, extent, stops) {
      c.clearRect(0, 0, w, h);
      var g = c.createRadialGradient(cx, cy, r * 0.985, cx, cy, r + thickness);
      stops.forEach(function (stop) { g.addColorStop(stop[0], rgba(color, stop[1] * colors.glow)); });
      c.fillStyle = g; c.fillRect(0, 0, w, h);
      var fade = c.createRadialGradient(hotX, hotY, 0, hotX, hotY, extent);
      fade.addColorStop(0, "rgba(0,0,0,1)"); fade.addColorStop(0.45, "rgba(0,0,0,.42)"); fade.addColorStop(1, "rgba(0,0,0,0)");
      c.globalCompositeOperation = "destination-in";
      c.fillStyle = fade; c.fillRect(0, 0, w, h);
      c.globalCompositeOperation = "source-over";
      main.drawImage(layer, 0, 0, w, h);
    }
    air(colors.sky, reach * 0.5, reach * 2.15, [[0, 0.5], [0.12, 0.26], [0.42, 0.07], [1, 0]]);
    air(colors.warm, reach * 0.34, reach * (0.85 + heat * 0.45), [[0, 0.85], [0.1, 0.42], [0.38, 0.1], [1, 0]]);

    // The planet itself hides the light behind it.
    var body = main.createRadialGradient(cx + dx * r * 0.5, cy + dy * r * 0.5, 0, cx, cy, r);
    body.addColorStop(0, colors.body[0]); body.addColorStop(1, colors.body[1]);
    main.fillStyle = body;
    main.beginPath(); main.arc(cx, cy, r, 0, Math.PI * 2); main.fill();

    // Light bleeding over the edge, then the bright line of the horizon.
    var spill = main.createRadialGradient(hotX, hotY, 0, hotX, hotY, reach * 1.05);
    spill.addColorStop(0, rgba(colors.warm, 0.34 * colors.glow));
    spill.addColorStop(0.3, rgba(colors.sky, 0.15 * colors.glow));
    spill.addColorStop(1, rgba(colors.sky, 0));
    main.save();
    main.beginPath(); main.arc(cx, cy, r, 0, Math.PI * 2); main.clip();
    main.fillStyle = spill; main.fillRect(0, 0, w, h);
    main.restore();
    [[5, 0.16], [2.2, 0.5], [1.1, 1]].forEach(function (pass) {
      var line = main.createRadialGradient(hotX, hotY, 0, hotX, hotY, reach * 1.75);
      line.addColorStop(0, rgba(colors.core, pass[1]));
      line.addColorStop(0.16, rgba(colors.warm, 0.9 * pass[1]));
      line.addColorStop(0.42, rgba(colors.sky, 0.6 * pass[1]));
      line.addColorStop(1, rgba(colors.sky, 0));
      main.strokeStyle = line; main.lineWidth = pass[0];
      main.beginPath(); main.arc(cx, cy, r, 0, Math.PI * 2); main.stroke();
    });
  }

  /* The end of the page: the same planet, close up, with the sun straight ahead. */
  var horizon = document.getElementById("horizon");
  function paintHorizon() {
    if (!horizon) return;
    var w = horizon.offsetWidth, h = horizon.offsetHeight, ratio = Math.min(window.devicePixelRatio || 1, 2);
    if (!w) return;
    horizon.width = Math.round(w * ratio); horizon.height = Math.round(h * ratio);
    var r = Math.max(w * 1.05, 900), top = 150;
    paintPlanet(horizon, ratio, w, h, w / 2, top + r, r, 0, -1, Math.min(1, 430 / r));
  }

  /* ── Lights for places ────────────────────────── */

  var sprites = {};
  function sprite(color) {
    var key = color.join();
    if (sprites[key]) return sprites[key];
    var s = document.createElement("canvas"); s.width = s.height = 96;
    var c = s.getContext("2d"), g = c.createRadialGradient(48, 48, 0, 48, 48, 48);
    g.addColorStop(0, rgba([255, 255, 255], 1));
    g.addColorStop(0.09, rgba(color, 0.95));
    g.addColorStop(0.26, rgba(color, 0.32));
    g.addColorStop(1, rgba(color, 0));
    c.fillStyle = g; c.fillRect(0, 0, 96, 96);
    return (sprites[key] = s);
  }

  /* ── Drawing ──────────────────────────────────── */

  var spin = 0, tilt = 0.34, speed = 0, chosen = null, held = null;
  var LEVELS = 7, buckets = [];

  function draw(time) {
    var sinS = Math.sin(spin), cosS = Math.cos(spin), sinT = Math.sin(tilt), cosT = Math.cos(tilt);
    context.setTransform(1, 0, 0, 1, 0, 0);
    context.clearRect(0, 0, canvas.width, canvas.height);
    context.drawImage(backdrop, 0, 0);
    context.setTransform(scale, 0, 0, scale, 0, 0);

    for (var b = 0; b < LEVELS; b++) buckets[b] = [];
    for (var i = 0; i < land.length; i += 3) {
      var x = land[i] * cosS + land[i + 2] * sinS;
      var z0 = land[i + 2] * cosS - land[i] * sinS;
      var y = land[i + 1] * cosT - z0 * sinT;
      var z = land[i + 1] * sinT + z0 * cosT;
      if (z < 0.02) continue;
      var light = Math.max(0, x * sun[0] + y * sun[1] + z * sun[2]);
      var near = Math.max(0, x * 0.62 + y * 0.7);  // a little sky glow past the terminator
      var alpha = (colors.dotBase + colors.dotLight * Math.min(1, light * 2.4 + near * near * 0.42)) * Math.min(1, z * 2.6);
      var level = Math.min(LEVELS - 1, Math.floor(alpha * LEVELS));
      buckets[level].push(centerX + x * radius, centerY - y * radius, 0.75 + z * 0.55);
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
      context.drawImage(sprite(place.alert ? colors.alert : colors.quiet), place.x - glow, place.y - glow, glow * 2, glow * 2);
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
        label.classList.toggle("alert", !!chosen.alert);
      }
    }
    if (chosen) {
      var w = label.offsetWidth, below = width < 700, left = chosen.x + 18, top = chosen.y - 14;
      var flip = !below && left + w > width - 12;
      if (flip) left = chosen.x - w - 18;
      if (below) { left = Math.max(16, Math.min(width - w - 16, chosen.x - w / 2)); top = chosen.y + 16; }
      label.classList.toggle("flip", flip);
      label.classList.toggle("below", below);
      label.style.transform = "translate(" + Math.round(left) + "px," + Math.round(top) + "px)";
    }
  }

  /* ── Motion ───────────────────────────────────── */

  var running = false, visible = true, last = 0, IDLE = 0.021;  // radians per second

  function frame(time) {
    if (!running) return;
    var step = Math.min(0.05, (time - last) / 1000); last = time;
    if (!dragging) {
      if (Math.abs(speed) > IDLE * 1.05) speed *= Math.pow(0.12, step); else speed = held ? 0 : -IDLE;
      spin += speed * step;
    }
    draw(time);
    requestAnimationFrame(frame);
  }

  function update() {
    var go = visible && !document.hidden && !still.matches;
    if (go && !running) { running = true; last = performance.now(); requestAnimationFrame(frame); }
    if (!go) { running = false; draw(0); }
  }

  /* Drag to turn. Vertical swipes still scroll the page. */
  var dragging = false, startX = 0, startSpin = 0, moved = 0, lastX = 0, lastTime = 0;
  hero.addEventListener("pointerdown", function (e) {
    if (e.target.closest("a, button") || Math.hypot(e.clientX - rect().left - centerX, e.clientY - rect().top - centerY) > radius) return;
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

  // Open on the busiest place, so the first thing you see is news.
  var first = places[0] || { at: [20, 10] };
  spin = -first.at[1] * RAD - 0.12;
  layout();
  draw(0);
  paintHorizon();
  canvas.classList.add("ready");

  new IntersectionObserver(function (entries) {
    visible = entries[0].isIntersecting; update();
  }).observe(hero);
  document.addEventListener("visibilitychange", update);
  still.addEventListener("change", update);
  window.addEventListener("themechange", function () { sprites = {}; paintBackdrop(); paintHorizon(); if (!running) draw(0); });
  var pending;
  var resized = new ResizeObserver(function () {
    cancelAnimationFrame(pending);
    pending = requestAnimationFrame(function () { layout(); paintHorizon(); if (!running) draw(0); });
  });
  resized.observe(hero);
  resized.observe(words);
})();
