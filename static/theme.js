/* Runs before anything is drawn, so the page never flashes the wrong theme.
   It starts in the mode of the reader's device, and then remembers their choice. */
(function () {
  var saved = null;
  try { saved = localStorage.getItem("theme"); } catch (e) { /* storage is blocked */ }
  var light = window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches;
  document.documentElement.dataset.theme = saved === "light" || saved === "dark" ? saved : light ? "light" : "dark";
})();
