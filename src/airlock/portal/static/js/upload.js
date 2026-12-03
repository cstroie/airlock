// Uploader (SPEC § 10.2): pick files or a CD folder, read the DICOM headers in the browser,
// show a summary to confirm, then send each file with tus (resumable, chunked).
// The server re-checks everything; this summary is only for the person uploading.
(() => {
    'use strict';
    const DROP = /(^|\/)(autorun\.inf|desktop\.ini|thumbs\.db|\.ds_store)$|\.(exe|dll|com|bat|cmd|scr|msi|ps1|vbs|js|jar|sh|app|lnk|cpl|sys|drv|ocx)$/i;
    const WANTED = {
        '00100010': 'patient', '00100020': 'patient_id', '00100030': 'birth_date',
        '0020000D': 'study_uid', '00080020': 'study_date', '00080060': 'modality', '00081030': 'description',
    };
    const LONG_VR = new Set(['OB', 'OD', 'OF', 'OL', 'OW', 'SQ', 'UC', 'UN', 'UR', 'UT', 'OV', 'SV', 'UV']);

    // Minimal reader for little-endian DICOM headers (explicit or implicit VR). Returns null
    // for anything that is not a DICOM file with the "DICM" preamble.
    const readHeader = (buf) => {
        const v = new DataView(buf);
        if (buf.byteLength < 132 || v.getUint32(128, false) !== 0x4449434d) return null;
        const text = (o, n) => new TextDecoder('latin1').decode(new Uint8Array(buf, o, n)).replace(/[\0 ]+$/, '').trim();
        const out = {};
        let pos = 132;
        let implicit = false;
        while (pos + 8 <= buf.byteLength) {
            const group = v.getUint16(pos, true);
            const elem = v.getUint16(pos + 2, true);
            if (group > 0x0020 && group !== 0xfffe) break;
            const meta = group === 0x0002;
            let len;
            let start;
            if (implicit && !meta) {
                len = v.getUint32(pos + 4, true);
                start = pos + 8;
            } else {
                const vr = String.fromCharCode(v.getUint8(pos + 4), v.getUint8(pos + 5));
                if (LONG_VR.has(vr)) {
                    len = v.getUint32(pos + 8, true);
                    start = pos + 12;
                } else {
                    len = v.getUint16(pos + 6, true);
                    start = pos + 8;
                }
            }
            if (len === 0xffffffff) break; // undefined-length sequence: stop, enough read
            const tag = (group.toString(16).padStart(4, '0') + elem.toString(16).padStart(4, '0')).toUpperCase();
            if (start + len > buf.byteLength) break;
            if (tag === '00020010') implicit = text(start, len) === '1.2.840.10008.1.2';
            if (WANTED[tag]) out[WANTED[tag]] = text(start, len).replace(/\^/g, ' ').trim();
            pos = start + len;
        }
        return out;
    };

    const b64 = (s) => btoa(unescape(encodeURIComponent(s)));
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const size = (n) => (n >= 1073741824 ? (n / 1073741824).toFixed(1) + ' GB' : (n / 1048576).toFixed(1) + ' MB');

    document.querySelectorAll('[data-uploader]').forEach((root) => {
        const d = root.dataset;
        const chunk = parseInt(d.chunk, 10);
        const max = parseInt(d.max, 10);
        const pickers = root.querySelectorAll('input[type=file]');
        const summaryBox = root.querySelector('[data-summary]');
        const startBtn = root.querySelector('[data-start]');
        const bar = root.querySelector('progress');
        const status = root.querySelector('[data-status]');
        const form = document.getElementById(d.form);
        let files = [];
        let next = 0; // files already sent survive a retry
        let done = 0;
        const urls = new Map();
        let summary = { studies: [] };

        const show = (msg) => { status.textContent = msg; };

        const choose = async (list) => {
            files = Array.from(list).filter((f) => !DROP.test(f.webkitRelativePath || f.name) && f.size > 0);
            const dropped = list.length - files.length;
            const total = files.reduce((a, f) => a + f.size, 0);
            const studies = new Map();
            let other = 0;
            for (const f of files) {
                const head = readHeader(await f.slice(0, 131072).arrayBuffer());
                if (!head || !head.study_uid) { other += 1; continue; }
                const s = studies.get(head.study_uid) || { ...head, files: 0 };
                s.files += 1;
                studies.set(head.study_uid, s);
            }
            summary = { studies: Array.from(studies.values()).map((s) => ({ ...s, files: String(s.files) })) };
            const patients = new Set(summary.studies.map((s) => (s.patient_id || '') + '|' + (s.patient || '')));
            summaryBox.replaceChildren();
            const table = document.createElement('table');
            table.className = 'register';
            const headRow = table.createTHead().insertRow();
            [d.tPatient, d.tDate, d.tModality, d.tDescription, d.tFiles].forEach((h) => {
                const th = document.createElement('th'); th.textContent = h; headRow.appendChild(th);
            });
            const body = table.createTBody();
            summary.studies.forEach((s) => {
                const r = body.insertRow();
                [`${s.patient || '—'} ${s.patient_id ? '· ' + s.patient_id : ''} ${s.birth_date ? '· ' + s.birth_date : ''}`,
                    s.study_date || '—', s.modality || '—', s.description || '—', s.files].forEach((t) => { r.insertCell().textContent = t; });
            });
            if (summary.studies.length) summaryBox.appendChild(table);
            const p = document.createElement('p');
            p.className = 'small';
            p.textContent = `${files.length} ${d.tFilesCount} · ${size(total)}` + (other ? ` · ${other} ${d.tOther}` : '') + (dropped ? ` · ${dropped} ${d.tDropped}` : '');
            summaryBox.appendChild(p);
            if (patients.size > 1) {
                const w = document.createElement('p'); w.className = 'alert'; w.textContent = d.tSeveral; summaryBox.appendChild(w);
            }
            const tooBig = total > max;
            if (tooBig) { const w = document.createElement('p'); w.className = 'alert'; w.textContent = d.tTooBig; summaryBox.appendChild(w); }
            startBtn.hidden = !files.length || tooBig;
        };

        const tus = async (method, url, headers, body) => {
            const res = await fetch(url, {
                method, body, credentials: 'same-origin',
                headers: { 'Tus-Resumable': '1.0.0', 'X-CSRF-Token': d.csrf, ...headers },
            });
            return res;
        };

        const sendFile = async (f, done, total) => {
            const name = f.webkitRelativePath || f.name;
            let url = urls.get(f);
            let offset = 0;
            if (url) { // a retry: continue where the server stands
                const h = await tus('HEAD', url, {});
                if (h.ok) offset = parseInt(h.headers.get('Upload-Offset'), 10);
            } else {
                const created = await tus('POST', d.create, { 'Upload-Length': String(f.size), 'Upload-Metadata': 'filename ' + b64(name) });
                if (created.status === 415) return 0; // refused type: skipped, as the browser would have
                if (created.status !== 201) throw new Error((await created.json().catch(() => ({}))).error || created.status);
                url = created.headers.get('Location');
                urls.set(f, url);
            }
            let tries = 0;
            while (offset < f.size) {
                try {
                    const res = await tus('PATCH', url, { 'Upload-Offset': String(offset), 'Content-Type': 'application/offset+octet-stream' }, f.slice(offset, offset + chunk));
                    if (res.status === 204) { offset = parseInt(res.headers.get('Upload-Offset'), 10); tries = 0; }
                    else if (res.status === 409) { offset = parseInt(res.headers.get('Upload-Offset') || '0', 10); }
                    else throw new Error(String(res.status));
                } catch (e) {
                    tries += 1;
                    if (tries > 5) throw e;
                    await sleep(1000 * 2 ** tries);
                    const h = await tus('HEAD', url, {});
                    if (h.ok) offset = parseInt(h.headers.get('Upload-Offset'), 10);
                }
                bar.value = Math.round(((done + offset) / total) * 1000);
            }
            return f.size;
        };

        pickers.forEach((input) => input.addEventListener('change', () => choose(input.files)));
        startBtn.addEventListener('click', async () => {
            startBtn.disabled = true;
            pickers.forEach((i) => { i.disabled = true; });
            bar.hidden = false;
            const total = files.reduce((a, f) => a + f.size, 0) || 1;
            try {
                for (; next < files.length; next += 1) {
                    const f = files[next];
                    show(`${d.tSending} ${f.webkitRelativePath || f.name}`);
                    await sendFile(f, done, total);
                    done += f.size;
                }
            } catch (e) {
                show(`${d.tFailed} (${e.message})`);
                startBtn.disabled = false;
                return;
            }
            show(d.tDone);
            form.querySelector('[name=summary]').value = JSON.stringify(summary);
            form.submit();
        });
    });
})();
