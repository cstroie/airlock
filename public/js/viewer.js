// Airlock preview viewer — stack scrolling, zoom, pan. Phone first.
// NOT a diagnostic viewer: pre-rendered frames at a fixed window, no W/L,
// no measurements (ADR 0012).
//
// Frame sources:
//   data-source="url"      data-frames-url="/p/{series}/{frame}.webp"
//   data-source="phantom"  synthetic 3D Shepp–Logan phantom (design prototypes only)
(() => {
    'use strict';

    const root = document.querySelector('[data-viewer]');
    if (!root) return;

    const stage = root.querySelector('[data-stage]');
    const canvas = root.querySelector('[data-canvas]');
    const ctx = canvas.getContext('2d');
    const range = root.querySelector('[data-range]');
    const frameOut = root.querySelector('[data-frame]');
    const seriesOut = root.querySelector('[data-series-label]');
    const thumbs = Array.from(root.querySelectorAll('[data-thumb]'));

    const series = thumbs.map((t) => ({
        label: t.dataset.label,
        frames: parseInt(t.dataset.frames, 10),
        plane: t.dataset.plane || 'ax',
        window: t.dataset.window || 'soft',
    }));

    // ---------- frame sources ----------

    const phantom = (() => {
        // Modified 3D Shepp–Logan (Kak & Slaney geometry, Toft contrast).
        const E = [
            [0, 0, 0, 0.69, 0.92, 0.81, 0, 1.0],
            [0, -0.0184, 0, 0.6624, 0.874, 0.78, 0, -0.8],
            [0.22, 0, 0, 0.11, 0.31, 0.22, -18, -0.2],
            [-0.22, 0, 0, 0.16, 0.41, 0.28, 18, -0.2],
            [0, 0.35, -0.15, 0.21, 0.25, 0.41, 0, 0.1],
            [0, 0.1, 0.25, 0.046, 0.046, 0.05, 0, 0.1],
            [0, -0.1, 0.25, 0.046, 0.046, 0.05, 0, 0.1],
            [-0.08, -0.605, 0, 0.046, 0.023, 0.05, 0, 0.1],
            [0, -0.606, 0, 0.023, 0.023, 0.02, 0, 0.1],
            [0.06, -0.605, 0, 0.023, 0.046, 0.02, 0, 0.1],
        ].map(([x0, y0, z0, a, b, c, phi, d]) => {
            const r = (phi * Math.PI) / 180;
            return { x0, y0, z0, a2: a * a, b2: b * b, c2: c * c, cos: Math.cos(r), sin: Math.sin(r), d };
        });

        const value = (x, y, z) => {
            let v = 0;
            for (const e of E) {
                const dx = x - e.x0, dy = y - e.y0, dz = z - e.z0;
                const xr = dx * e.cos + dy * e.sin;
                const yr = -dx * e.sin + dy * e.cos;
                if ((xr * xr) / e.a2 + (yr * yr) / e.b2 + (dz * dz) / e.c2 <= 1) v += e.d;
            }
            return v;
        };

        const N = 256;
        const cache = new Map();
        // deterministic noise so frames look like acquired images, not vectors
        const noise = (i, f) => {
            let h = (i * 374761393 + f * 668265263) | 0;
            h = Math.imul(h ^ (h >>> 13), 1274126177);
            return ((h ^ (h >>> 16)) & 1023) / 1023 - 0.5;
        };

        return (s, f) => {
            const key = s + ':' + f;
            if (cache.has(key)) return cache.get(key);
            const sr = series[s];
            const t = sr.frames > 1 ? -0.85 + (1.7 * f) / (sr.frames - 1) : 0;
            const img = new ImageData(N, N);
            const px = img.data;
            const bone = sr.window === 'bone';
            for (let j = 0; j < N; j++) {
                const v1 = 1 - (2 * j) / (N - 1);
                for (let i = 0; i < N; i++) {
                    const u = -1 + (2 * i) / (N - 1);
                    let v;
                    if (sr.plane === 'ax') v = value(u, v1, t);
                    else if (sr.plane === 'cor') v = value(u, t, v1);
                    else v = value(t, u, v1);
                    let g = bone ? (v - 0.12) / 0.9 : v / 0.42;
                    const k = j * N + i;
                    g += noise(k, f + s * 997) * (bone ? 0.05 : 0.035) * (v > 0.05 ? 1 : 0.4);
                    g = Math.max(0, Math.min(1, g));
                    const c = Math.round(255 * Math.pow(g, 0.92));
                    const o = k * 4;
                    px[o] = c; px[o + 1] = c; px[o + 2] = c; px[o + 3] = 255;
                }
            }
            const off = document.createElement('canvas');
            off.width = N; off.height = N;
            off.getContext('2d').putImageData(img, 0, 0);
            cache.set(key, off);
            return off;
        };
    })();

    const urlSource = (() => {
        const tpl = root.dataset.framesUrl || '';
        const cache = new Map();
        return (s, f, done) => {
            const key = s + ':' + f;
            if (cache.has(key)) { const im = cache.get(key); if (im.complete) return im; im.addEventListener('load', done, { once: true }); return null; }
            const im = new Image();
            im.decoding = 'async';
            im.src = tpl.replace('{series}', String(s + 1)).replace('{frame}', String(f + 1));
            im.addEventListener('load', done, { once: true });
            cache.set(key, im);
            return null;
        };
    })();

    const source = root.dataset.source === 'phantom' ? phantom : urlSource;

    // ---------- state and drawing ----------

    let cur = 0;
    let frame = 0;
    let zoom = 1;
    let panX = 0;
    let panY = 0;

    const draw = () => {
        const img = source(cur, frame, draw);
        ctx.fillStyle = '#000';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        if (img) {
            ctx.imageSmoothingEnabled = true;
            ctx.imageSmoothingQuality = 'high';
            ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        }
        canvas.style.transform = `translate(${panX}px, ${panY}px) scale(${zoom})`;
        frameOut.textContent = `${String(frame + 1).padStart(String(series[cur].frames).length, ' ')} / ${series[cur].frames}`;
        range.value = String(frame);
    };

    const setFrame = (f) => {
        const max = series[cur].frames - 1;
        frame = Math.max(0, Math.min(max, f));
        draw();
    };

    const setSeries = (s) => {
        cur = s;
        range.max = String(series[s].frames - 1);
        thumbs.forEach((t, i) => (i === s ? t.setAttribute('aria-current', 'true') : t.removeAttribute('aria-current')));
        seriesOut.textContent = series[s].label;
        setFrame(Math.floor(series[s].frames / 2));
    };

    const setZoom = (z) => {
        zoom = Math.max(1, Math.min(6, z));
        if (zoom === 1) { panX = 0; panY = 0; }
        draw();
    };

    // ---------- input ----------

    range.addEventListener('input', () => setFrame(parseInt(range.value, 10)));

    stage.addEventListener('wheel', (e) => {
        e.preventDefault();
        if (e.ctrlKey) setZoom(zoom * (e.deltaY < 0 ? 1.15 : 1 / 1.15));
        else setFrame(frame + (e.deltaY > 0 ? 1 : -1));
    }, { passive: false });

    // pointers: one finger/mouse = scroll frames (vertical) or pan (when zoomed); two = pinch zoom
    const pts = new Map();
    let last = null;
    let pinch = null;
    let acc = 0;

    stage.addEventListener('pointerdown', (e) => {
        stage.setPointerCapture(e.pointerId);
        pts.set(e.pointerId, { x: e.clientX, y: e.clientY });
        last = { x: e.clientX, y: e.clientY };
        if (pts.size === 2) {
            const [a, b] = Array.from(pts.values());
            pinch = { d: Math.hypot(a.x - b.x, a.y - b.y), z: zoom };
        }
    });
    stage.addEventListener('pointermove', (e) => {
        if (!pts.has(e.pointerId)) return;
        pts.set(e.pointerId, { x: e.clientX, y: e.clientY });
        if (pts.size === 2 && pinch) {
            const [a, b] = Array.from(pts.values());
            setZoom(pinch.z * (Math.hypot(a.x - b.x, a.y - b.y) / pinch.d));
            return;
        }
        const dx = e.clientX - last.x;
        const dy = e.clientY - last.y;
        last = { x: e.clientX, y: e.clientY };
        if (zoom > 1) { panX += dx; panY += dy; draw(); return; }
        acc += dy;
        const step = 8;
        while (Math.abs(acc) >= step) { setFrame(frame + (acc > 0 ? 1 : -1)); acc -= Math.sign(acc) * step; }
    });
    const end = (e) => { pts.delete(e.pointerId); if (pts.size < 2) pinch = null; };
    stage.addEventListener('pointerup', end);
    stage.addEventListener('pointercancel', end);
    stage.addEventListener('dblclick', () => setZoom(zoom > 1 ? 1 : 2));

    root.querySelector('[data-zoom-in]').addEventListener('click', () => setZoom(zoom * 1.4));
    root.querySelector('[data-zoom-out]').addEventListener('click', () => setZoom(zoom / 1.4));
    root.querySelector('[data-zoom-reset]').addEventListener('click', () => setZoom(1));
    root.querySelector('[data-prev]').addEventListener('click', () => setFrame(frame - 1));
    root.querySelector('[data-next]').addEventListener('click', () => setFrame(frame + 1));

    document.addEventListener('keydown', (e) => {
        if (e.target.closest('input, textarea, select')) return;
        if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') { setFrame(frame - 1); e.preventDefault(); }
        if (e.key === 'ArrowDown' || e.key === 'ArrowRight') { setFrame(frame + 1); e.preventDefault(); }
        if (e.key === '+' || e.key === '=') setZoom(zoom * 1.4);
        if (e.key === '-') setZoom(zoom / 1.4);
        if (e.key === '0') setZoom(1);
    });

    thumbs.forEach((t, i) => {
        t.addEventListener('click', () => setSeries(i));
        const c = t.querySelector('canvas');
        if (c && source === phantom) {
            const g = c.getContext('2d');
            g.drawImage(phantom(i, Math.floor(series[i].frames / 2)), 0, 0, c.width, c.height);
        }
    });

    setSeries(0);
})();
