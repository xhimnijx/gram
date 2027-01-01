/* Minimal progressive-enhancement helper for gram.maximgil.com.
 * Zero trackers, zero cookies, zero network calls.
 * Handles Simple/Advanced mode switching, copy-to-clipboard buttons, and
 * auto-closing the native <details> mobile navigation drawer.
 */
(function () {
  "use strict";
  var KEY = "gram_site_mode";
  var root = document.documentElement;
  root.classList.remove("no-js");
  root.classList.add("js-enabled");

  function currentMode() {
    return root.dataset.mode === "advanced" ? "advanced" : "simple";
  }

  function syncModeButtons(mode) {
    var btns = document.querySelectorAll("[data-set-mode]");
    for (var i = 0; i < btns.length; i++) {
      var btn = btns[i];
      if (btn.hasAttribute("aria-pressed")) {
        var isActive = btn.getAttribute("data-set-mode") === mode;
        btn.setAttribute("aria-pressed", isActive ? "true" : "false");
      }
    }
  }

  function applyMode(nextMode, scrollTopIfInPage) {
    if (nextMode !== "simple" && nextMode !== "advanced") return;
    root.dataset.mode = nextMode;
    try {
      window.localStorage.setItem(KEY, nextMode);
    } catch (_) {}
    syncModeButtons(nextMode);
    if (scrollTopIfInPage) {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  }

  syncModeButtons(currentMode());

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
    var target = ev.target;
    if (!target || !target.closest) return;

    // 1. Reading mode toggle or in-page mode switch button
    var modeBtn = target.closest("[data-set-mode]");
    if (modeBtn) {
      var next = modeBtn.getAttribute("data-set-mode");
      var inPageSwitch = !modeBtn.closest(".mode-toggle");
      applyMode(next, inPageSwitch);
      return;
    }

    // 2. Copy-to-clipboard button
    var copyBtn = target.closest(".copy-btn");
    if (copyBtn) {
      var targetId = copyBtn.getAttribute("data-copy-target");
      var direct = copyBtn.getAttribute("data-copy-text");
      var value = direct;
      if (!value && targetId) {
        var el = document.getElementById(targetId);
        if (el) value = el.textContent.trim();
      }
      if (!value) {
        var wrap = copyBtn.closest(".code-block");
        if (wrap) {
          var pre = wrap.querySelector("pre");
          if (pre) value = pre.textContent.trim();
        }
      }
      if (value) copyText(value, copyBtn);
      return;
    }

    // 3. Auto-close mobile <details class="nav-drawer"> after selecting a link
    var drawerLink = target.closest(".nav-drawer a");
    if (drawerLink) {
      var drawer = drawerLink.closest("details.nav-drawer");
      if (drawer) drawer.removeAttribute("open");
      return;
    }

    // 4. Close open mobile drawer when tapping outside it
    var openDrawer = document.querySelector("details.nav-drawer[open]");
    if (openDrawer && !openDrawer.contains(target)) {
      openDrawer.removeAttribute("open");
    }
  });

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      var openDrawer = document.querySelector("details.nav-drawer[open]");
      if (openDrawer) openDrawer.removeAttribute("open");
    }
  });
})();
