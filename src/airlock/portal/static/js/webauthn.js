// Security keys and passkeys (WebAuthn). Forms marked data-webauthn="create" or "get" carry
// the server's options in data-options (base64url for binary values); the result goes back
// in hidden fields, as base64url. No inline scripts: CSP.
(() => {
    'use strict';
    const dec = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const set = (form, name, value) => { const f = form.querySelector(`input[name="${name}"]`); if (f) f.value = value; };

    document.querySelectorAll('form[data-webauthn]').forEach((form) => {
        const mode = form.dataset.webauthn;
        const error = form.querySelector('[data-webauthn-error]');
        if (!window.PublicKeyCredential) {
            if (error) error.hidden = false;
            form.querySelectorAll('button').forEach((b) => { b.disabled = true; });
            return;
        }
        form.addEventListener('submit', async (event) => {
            if (form.dataset.done) return;
            event.preventDefault();
            const o = JSON.parse(form.dataset.options);
            o.challenge = dec(o.challenge);
            try {
                if (mode === 'create') {
                    o.user.id = dec(o.user.id);
                    o.excludeCredentials = o.excludeCredentials.map((c) => ({ ...c, id: dec(c.id) }));
                    const cred = await navigator.credentials.create({ publicKey: o });
                    set(form, 'client_data', enc(cred.response.clientDataJSON));
                    set(form, 'attestation', enc(cred.response.attestationObject));
                } else {
                    o.allowCredentials = o.allowCredentials.map((c) => ({ ...c, id: dec(c.id) }));
                    const cred = await navigator.credentials.get({ publicKey: o });
                    set(form, 'credential_id', enc(cred.rawId));
                    set(form, 'client_data', enc(cred.response.clientDataJSON));
                    set(form, 'authenticator_data', enc(cred.response.authenticatorData));
                    set(form, 'signature', enc(cred.response.signature));
                }
            } catch (e) {
                if (error) error.hidden = false;
                return;
            }
            form.dataset.done = '1';
            form.submit();
        });
    });
})();
