/* Minimal progressive-enhancement helper for gram.maximgil.com.
 * Zero trackers, zero cookies, zero network calls.
 * The entire site remains 100% readable and functional with JavaScript disabled.
 */
(function () {
  "use strict";
  document.documentElement.classList.add("js-enabled");

  function copyText(text, btn) {
    function markCopied() {
      var orig = btn.getAttribute("data-orig-label") || btn.textContent;
      btn.setAttribute("data-orig-label", orig);
      btn.textContent = "Copied";
      btn.setAttribute("data-copied", "true");
      window.setTimeout(function () {
        btn.textContent = orig;
        btn.removeAttribute("data-copied");
      }, 1800);
    }

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(markCopied, function () {
        fallbackCopy(text, markCopied);
      });
    } else {
      fallbackCopy(text, markCopied);
    }
  }

  function fallbackCopy(text, onDone) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      onDone();
    } catch (_) {
      /* User can select and copy directly from the pre/code block. */
    }
    document.body.removeChild(ta);
  }

  document.addEventListener("click", function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest(".copy-btn") : null;
    if (!btn) return;
    var targetId = btn.getAttribute("data-copy-target");
    var direct = btn.getAttribute("data-copy-text");
    var value = direct;
    if (!value && targetId) {
      var el = document.getElementById(targetId);
      if (el) value = el.textContent.trim();
    }
    if (!value) {
      var wrap = btn.closest(".code-block");
      if (wrap) {
        var pre = wrap.querySelector("pre");
        if (pre) value = pre.textContent.trim();
      }
    }
    if (value) copyText(value, btn);
  });
})();
