// Proof of work for the public ticket form (SECURITY § 3.3). Self-hosted, no tracking:
// find a nonce so that SHA-256("<challenge>:<nonce>") starts with N zero bits.
// Challenge format "<seq>.<bits>.<issued>.<mac>"; the server checks it once.
(() => {
    'use strict';
    const zeroBits = (bytes) => {
        let n = 0;
        for (const b of bytes) {
            if (b === 0) { n += 8; continue; }
            return n + Math.clz32(b) - 24;
        }
        return n;
    };

    const solve = async (challenge, bits) => {
        const enc = new TextEncoder();
        for (let i = 0; ; i += 1) {
            const nonce = i.toString(36);
            const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`${challenge}:${nonce}`)));
            if (zeroBits(digest) >= bits) return nonce;
        }
    };

    document.querySelectorAll('form[data-pow]').forEach((form) => {
        const challenge = form.dataset.pow;
        const bits = Number(challenge.split('.')[1] || 0);
        const field = form.querySelector('input[name="pow_nonce"]');
        const status = form.querySelector('[data-pow-status]');
        let solving = null;
        const start = () => { if (!solving && bits > 0 && window.crypto && crypto.subtle) solving = solve(challenge, bits); return solving; };
        // Start early: by the time the code is typed, the work is usually done.
        form.addEventListener('focusin', start, { once: true });
        form.addEventListener('submit', async (e) => {
            if (field.value || bits === 0) return;
            e.preventDefault();
            if (status) status.hidden = false;
            const button = form.querySelector('button[type="submit"]');
            if (button) button.disabled = true;
            field.value = await start();
            form.submit();
        });
    });
})();
