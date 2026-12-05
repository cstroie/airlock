// Live status of a waiting page (SPEC D96). The server streams what the bridge is doing
// (Server-Sent Events); this shows the stage, the count and a bar, and reloads the page when
// the state it was rendered in is over, so the server renders the result. Without
// JavaScript, or when the stream cannot be had, the page is what it always was.
(() => {
    'use strict';
    const box = document.querySelector('[data-live]');
    if (!box || !window.EventSource) return;
    const text = box.querySelector('.live__text');
    const count = box.querySelector('.live__count');
    const bar = box.querySelector('.live__bar');
    const t = box.dataset; // data-t-<word> carries the translated words
    const rendered = box.dataset.status;
    let source = null;
    let reloading = false;

    const fill = (template, values) => template.replace(/\{(\w+)\}/g, (_, k) => String(values[k] ?? ''));

    function show(state) {
        let line = t.tWorking;
        if (state.bridge === 'queued') line = t.tQueued;
        if (state.stage && t['t' + state.stage[0].toUpperCase() + state.stage.slice(1)]) {
            line = t['t' + state.stage[0].toUpperCase() + state.stage.slice(1)];
            if (state.parts > 1 && state.part) line += ` (${fill(t.tPart, state)})`;
        }
        if (state.delayed && t.tDelayed) line = t.tDelayed; // an earlier attempt failed: say it takes longer
        if (text.textContent !== line) text.textContent = line; // announced once per change
        const known = Number.isFinite(state.done) && Number.isFinite(state.total) && state.total > 0;
        count.hidden = bar.hidden = !known;
        if (known) {
            count.textContent = `${state.done} / ${state.total}`;
            bar.value = Math.min(100, Math.round((100 * state.done) / state.total));
        }
    }

    function onState(event) {
        const state = JSON.parse(event.data);
        if (!state.live || state.status !== rendered) {
            reloading = true; // the page was rendered for another state: let the server render it again
            if (source) source.close();
            window.setTimeout(() => window.location.reload(), 300);
            return;
        }
        show(state);
    }

    function open() {
        if (source || reloading) return;
        source = new EventSource(box.dataset.live);
        source.addEventListener('state', onState);
        source.onerror = () => { // the browser reconnects by itself; say so meanwhile
            if (!reloading) text.textContent = t.tReconnecting;
        };
    }

    function close() {
        if (source) source.close();
        source = null;
    }

    // A hidden page (locked phone, other tab) holds no stream; the notification still arrives.
    document.addEventListener('visibilitychange', () => (document.hidden ? close() : open()));
    open();
})();
