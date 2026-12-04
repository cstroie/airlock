/* Opened <details class="disclose"> float over the page (see airlock.css), so
 * they close on Escape and on a click outside. */
(function () {
    "use strict";
    function open() { return document.querySelectorAll("details.disclose[open]"); }
    document.addEventListener("keydown", function (e) {
        if (e.key !== "Escape") return;
        open().forEach(function (d) {
            if (d.contains(document.activeElement)) { var s = d.querySelector("summary"); if (s) s.focus(); }
            d.removeAttribute("open");
        });
    });
    document.addEventListener("click", function (e) {
        open().forEach(function (d) { if (!d.contains(e.target)) d.removeAttribute("open"); });
    });
})();
