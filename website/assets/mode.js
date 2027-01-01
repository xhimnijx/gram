/* Pre-paint reading mode bootstrap for gram.maximgil.com.
 * External same-origin script (CSP script-src 'self', zero inline scripts, zero cookies).
 * Priority: ?mode=simple|advanced -> localStorage('gram_site_mode') -> 'simple'.
 */
(function () {
  "use strict";
  var KEY = "gram_site_mode";
  var mode = "";
  try {
    var params = new URLSearchParams(window.location.search);
    var q = (params.get("mode") || "").toLowerCase();
    if (q === "simple" || q === "advanced") {
      mode = q;
      try {
        window.localStorage.setItem(KEY, mode);
      } catch (_) {}
    }
  } catch (_) {}
  if (!mode) {
    try {
      var saved = window.localStorage.getItem(KEY);
      if (saved === "simple" || saved === "advanced") {
        mode = saved;
      }
    } catch (_) {}
  }
  if (!mode) {
    mode = "simple";
  }
  var root = document.documentElement;
  root.dataset.mode = mode;
  root.classList.remove("no-js");
  root.classList.add("js-enabled");
})();
