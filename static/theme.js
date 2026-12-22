/* Runs before anything is drawn, so the page never flashes the wrong theme. */
try {
  if (/^(day|light)$/.test(localStorage.getItem("tb-theme"))) document.documentElement.dataset.theme = "day";
} catch (e) { /* Storage is blocked: stay with night. */ }
