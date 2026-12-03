// Print button on the desk ticket page (no inline scripts: CSP).
(() => {
    'use strict';
    document.querySelectorAll('[data-print]').forEach((b) => b.addEventListener('click', () => window.print()));
})();
