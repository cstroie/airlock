// Error message → field (WCAG 3.3.1, 2.4.3). The server renders one message, #form-error,
// with data-field naming the control it concerns. Mark that control invalid, describe it
// by the message, add a link to it, and move focus to the message so it is read first.
(() => {
    'use strict';
    const alert = document.getElementById('form-error');
    if (!alert) return;
    const name = alert.dataset.field;
    if (name) {
        const scope = alert.closest('form') || document;
        const shown = (el) => el.type !== 'hidden' && el.getClientRects().length > 0;
        const candidates = Array.from(scope.querySelectorAll('[name]')).filter((el) => el.name === name);
        const control = candidates.find(shown) || null;
        if (control) {
            if (!control.id) control.id = `field-${name.replace(/[^a-z0-9_-]/gi, '')}`;
            control.setAttribute('aria-invalid', 'true');
            const ids = (control.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean);
            if (!ids.includes('form-error')) control.setAttribute('aria-describedby', ids.concat('form-error').join(' '));
            const link = document.createElement('a');
            link.href = `#${control.id}`;
            link.className = 'alert__fix';
            link.textContent = alert.dataset.fix || '→';
            link.addEventListener('click', (e) => { e.preventDefault(); control.focus(); });
            alert.append(' ', link);
        }
    }
    if (!document.querySelector('[autofocus]')) alert.focus();
})();
