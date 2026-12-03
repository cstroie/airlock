// Segmented code input: auto-advance, backspace to previous, paste spreads.
// Progressive enhancement: without JS each cell is a plain field.
(() => {
    'use strict';
    const ALLOWED = /[A-Za-z0-9]/;

    document.querySelectorAll('[data-code-input]').forEach((box, boxIndex) => {
        const cells = Array.from(box.querySelectorAll('.code__cell'));
        const numeric = cells[0] && cells[0].inputMode === 'numeric';
        const ok = (ch) => (numeric ? /[0-9]/.test(ch) : ALLOWED.test(ch));

        const fill = (start, text) => {
            const chars = Array.from(text).filter(ok);
            let i = start;
            for (const ch of chars) {
                if (i >= cells.length) break;
                cells[i].value = numeric ? ch : ch.toUpperCase();
                i += 1;
            }
            cells[Math.min(i, cells.length - 1)].focus();
        };

        cells.forEach((cell, idx) => {
            cell.addEventListener('input', () => {
                const v = cell.value;
                if (v.length > 1) { cell.value = ''; fill(idx, v); return; }
                if (v && !ok(v)) { cell.value = ''; return; }
                cell.value = numeric ? v : v.toUpperCase();
                if (v && idx < cells.length - 1) cells[idx + 1].focus();
            });
            cell.addEventListener('keydown', (e) => {
                if (e.key === 'Backspace' && !cell.value && idx > 0) { cells[idx - 1].focus(); cells[idx - 1].value = ''; e.preventDefault(); }
                if (e.key === 'ArrowLeft' && idx > 0) { cells[idx - 1].focus(); e.preventDefault(); }
                if (e.key === 'ArrowRight' && idx < cells.length - 1) { cells[idx + 1].focus(); e.preventDefault(); }
            });
            cell.addEventListener('paste', (e) => {
                e.preventDefault();
                fill(idx, (e.clipboardData || window.clipboardData).getData('text'));
            });
            cell.addEventListener('focus', () => cell.select());
        });

        // The QR on a printed ticket opens "/#CODE": the fragment never reaches the server
        // or its logs. Fill the first code field from it, then drop it from the address bar.
        const m = /^#([A-Za-z0-9]{12})$/.exec(window.location.hash);
        if (boxIndex === 0 && m && cells.length === 12) {
            fill(0, m[1]);
            history.replaceState(null, '', window.location.pathname + window.location.search);
        }
    });
})();
