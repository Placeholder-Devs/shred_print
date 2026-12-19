// Kiosk download page: turn the placeholder button into a real link once
// KIOSK_DOWNLOAD_URL is set in config.js. Only https links are accepted.
(function () {
  "use strict";

  function init() {
    const url = String(window.SHRED_PRINT_CONFIG.KIOSK_DOWNLOAD_URL || "").trim();
    const btn = document.getElementById("download-btn");
    const note = document.getElementById("download-note");

    let ok = false;
    try {
      ok = url !== "" && new URL(url).protocol === "https:";
    } catch (_e) {
      ok = false;
    }

    if (ok) {
      btn.href = url;
      btn.removeAttribute("aria-disabled");
      btn.textContent = "Download for Windows";
      btn.setAttribute("rel", "noopener noreferrer");
      note.textContent = "Only download the kiosk from this page.";
    } else {
      btn.addEventListener("click", function (ev) {
        ev.preventDefault();
      });
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
