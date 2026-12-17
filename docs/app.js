/* app.js - UI for the client-side EML Inspector. All processing happens in the browser. */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const state = { scanned: 0, high: 0, batch: null, current: null };

  const esc = (v) => String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  const titleCase = (k) => k.replace(/-/g, ' ').replace(/\w\S*/g, (w) => w[0].toUpperCase() + w.slice(1).toLowerCase());

  function flash(msg) {
    const box = $('flash');
    if (!msg) { box.hidden = true; box.innerHTML = ''; return; }
    box.hidden = false;
    box.innerHTML = '<div class="flash-message">' + esc(msg) + '</div>';
  }

  function updateStats() {
    $('stat-scanned').textContent = state.scanned;
    $('stat-high').textContent = state.high;
  }

  function record(parsed) {
    state.scanned += 1;
    if (parsed.risk_level === 'High') state.high += 1;
    updateStats();
  }

  // ---------- rendering ----------

  function renderResult(r, backToBatch) {
    const hs = r.header_summary;
    const auth = hs.auth || {};
    const icon = r.risk_level === 'High' ? '⚠' : r.risk_level === 'Medium' ? '△' : '✓';

    const authChips = ['spf', 'dkim', 'dmarc'].map((m) => {
      const val = auth[m] || 'missing';
      const cls = 'auth-chip ' + (val === 'pass' ? 'pass' : (val === 'fail' || val === 'softfail') ? 'fail' : 'missing');
      return `<div class="${cls}">${m.toUpperCase()}: ${esc(val)}</div>`;
    }).join('');

    const links = r.links.length
      ? `<div class="indicators-intro">Found ${r.links.length} link${r.links.length === 1 ? '' : 's'} in the body:</div><div>` +
        r.links.map((l) => {
          const cls = l.is_shortener ? 'indicator-pill short' : l.is_suspicious_tld ? 'indicator-pill bad' : 'indicator-pill good';
          const tag = l.is_shortener ? '<span>· URL shortener</span>' : l.is_suspicious_tld ? `<span>· Suspicious TLD ${esc(l.tld)}</span>` : '';
          return `<div class="${cls}"><span>${esc(l.domain)}</span>${tag}<span class="indicator-url">${esc(l.url)}</span></div>`;
        }).join('') + '</div>'
      : '<div class="indicators-none">No links detected in the message body.</div>';

    const reasons = r.risk_reasons.length
      ? '<ul class="insights-list">' + r.risk_reasons.map((x) => `<li class="insight-pill">${esc(x)}</li>`).join('') + '</ul>'
      : '<div class="insights-empty">No notable anomalies detected from headers, links or attachments.</div>';

    const row = (label, val) => `<div class="header-summary-row"><span class="header-summary-label">${label}</span><span>${esc(val)}</span></div>`;
    const fromText = (hs.from_name || '') + (hs.from_email ? ` <${hs.from_email}>` : '');

    // Email HTML is untrusted: show it in a sandboxed iframe with remote content blocked.
    let content;
    if (r.is_html) {
      const doc = '<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; img-src data:; style-src \'unsafe-inline\'">' +
        '<base target="_blank"><body style="font-family:sans-serif;color:#111">' + r.body_rendered;
      content = `<iframe class="html-preview-frame" sandbox="" referrerpolicy="no-referrer" srcdoc="${esc(doc)}" title="Email HTML preview"></iframe>` +
        '<p class="preview-note">Shown in a sandbox: scripts, remote images and trackers are blocked.</p>';
    } else {
      content = `<pre id="preview-body-text">${esc(r.body)}</pre>`;
    }

    const headerItems = Object.keys(r.headers).map((k) =>
      `<div class="header-item header-box"><strong>${esc(titleCase(k))}:</strong> <span>${esc(r.headers[k])}</span></div>`).join('');

    let attach = '<span class="muted-text">No attachments detected.</span>';
    let hashes = '';
    if (r.attachments.length) {
      const n = r.attachments.length;
      const items = r.attachments.map((a, i) => {
        const badge = a.risk_level === 'High' ? 'badge-high' : a.risk_level === 'Medium' ? 'badge-medium' : 'badge-low';
        return `<li><div class="attachment-row">
          <div class="attachment-pill ${badge}"><span class="ext">${esc(a.ext || '?')}</span>
            <span class="attachment-name">${esc(a.filename)}</span>
            <span class="attachment-meta">· ${esc(a.file_type)}</span>
            <span class="attachment-meta">· ${a.size} bytes</span></div>
          <a class="attachment-download-icon" href="#" data-dl="${i}" title="Download attachment">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3v12m0 0l-4-4m4 4l4-4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><path d="M5 19h14" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>
          </a></div>
          <div class="attachment-meta-row"><small>${esc(a.risk_label)} · </small>
            <small><a href="${esc(a.vt_url)}" target="_blank" rel="noopener noreferrer">View hash on VirusTotal</a></small></div></li>`;
      }).join('');
      attach = `<div class="attachments-header-row"><span class="attachments-count">${n} attachment${n === 1 ? '' : 's'}</span></div><ul>${items}</ul>
        <div class="attachments-download-all-row"><a class="attachments-download-all" href="#" data-dl-all="1">
          <span class="download-all-icon-circle">⬇</span><span>Download all attachments (.zip)</span></a></div>`;
      hashes = '<div class="attachments-hashes"><h4 class="hashes-heading">Forensic hashes</h4>' + r.attachments.map((a) =>
        `<div class="hash-attachment"><div class="hash-attachment-name">${esc(a.filename)}</div>
          <div class="hash-row"><span class="hash-label">MD5</span><span class="hash-value">${a.md5}</span></div>
          <div class="hash-row"><span class="hash-label">SHA-1</span><span class="hash-value">${a.sha1}</span></div>
          <div class="hash-row"><span class="hash-label">SHA-256</span><span class="hash-value">${a.sha256}</span></div></div>`).join('') + '</div>';
    }

    return `<section class="results-section" id="results"><div class="container">
      ${backToBatch ? '<button class="back-link" id="back-batch">← Back to batch results</button>' : ''}
      <div class="results-header">
        <div><h2>Analysis results</h2><p>Headers, attachments, and content extracted from the opened EML file.</p></div>
        <div class="results-header-right"><div class="tabs">
          <button class="tab-btn active" data-tab="preview-tab">Preview</button>
          <button class="tab-btn" data-tab="code-tab">Raw Code</button></div></div>
      </div>
      <div id="preview-tab" class="tab-content"><div class="results-layout">
        <div class="card-block"><h3>💡 Insights</h3><div class="insights-block">
          <div class="insights-risk-line">
            <span class="insights-level insights-level-${r.risk_level.toLowerCase()}">${icon} ${esc(r.risk_level)} risk</span>
            <span class="insights-score">Score: ${r.risk_score}</span></div>
          <div class="insights-auth-row"><span class="insights-auth-label">Authentication:</span><div class="auth-chip-row">${authChips}</div></div>
          <div class="insights-links-block">${links}</div>${reasons}</div></div>
        <div class="card-block"><h3>📧 Email overview</h3><div class="header-summary">
          ${row('From:', fromText.trim())}
          ${hs.reply_to ? row('Reply-To:', hs.reply_to) : ''}
          ${hs.return_path ? row('Return-Path:', hs.return_path) : ''}
          ${row('Subject:', hs.subject || '—')}${row('Date:', hs.date || '—')}</div></div>
        <div class="card-block"><h3>📨 Email content</h3><div class="email-body">${content}</div></div>
        <div class="card-block"><h3>Raw header fields</h3><div class="headers-grid headers-grid-margin">${headerItems}</div></div>
        <div class="card-block"><h3>📎 Attachments &amp; forensic hashes</h3><div class="attachments-list">${attach}</div>${hashes}</div>
      </div></div>
      <div id="code-tab" class="tab-content" style="display:none;"><div class="card-block"><h3>Raw MIME source</h3>
        <div class="code-container"><pre id="code-display" class="line-numbers"><code class="language-markup">${esc(r.raw_content)}</code></pre></div></div></div>
    </div></section>`;
  }

  function renderBatch(rows) {
    const body = rows.map((row) => `<tr>
      <td>${row.index !== null ? `<button class="batch-link" data-idx="${row.index}">${esc(row.file_name)}</button>` : esc(row.file_name)}</td>
      <td>${esc(row.from_email)}</td><td>${esc(row.subject)}</td><td>${row.attachments_count}</td>
      <td>${esc(row.risk_level)}</td><td>${row.risk_score}</td></tr>`).join('');
    return `<section class="batch-section" id="results"><div class="container">
      <div class="results-header"><div><h2>Batch results (ZIP)</h2><p>Each row represents one <code>.eml</code> from your archive.</p></div>
        <div><span class="risk-badge risk-medium">Batch processed <span class="score">${rows.length} emails</span></span></div></div>
      <div class="card-block"><table class="batch-table"><thead><tr>
        <th>File</th><th>From</th><th>Subject</th><th>Attachments</th><th>Risk</th><th>Score</th></tr></thead>
        <tbody>${body}</tbody></table></div></div></section>`;
  }

  // ---------- wiring ----------

  function show(html, scroll) {
    $('results-root').innerHTML = html;
    $('nav-results').hidden = !html;
    wire();
    if (scroll) { const el = $('results'); if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
  }

  function download(name, bytes, mime) {
    const url = URL.createObjectURL(new Blob([bytes], { type: mime || 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function wire() {
    document.querySelectorAll('.tab-btn').forEach((btn) => btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b === btn));
      const target = btn.getAttribute('data-tab');
      ['preview-tab', 'code-tab'].forEach((id) => { const el = $(id); if (el) el.style.display = id === target ? 'block' : 'none'; });
      if (target === 'code-tab' && window.Prism) Prism.highlightElement($('code-display').querySelector('code'));
    }));
    document.querySelectorAll('[data-dl]').forEach((a) => a.addEventListener('click', (e) => {
      e.preventDefault();
      const att = state.current.attachments_raw[+a.getAttribute('data-dl')];
      download(att.filename, att.content);
    }));
    document.querySelectorAll('[data-dl-all]').forEach((a) => a.addEventListener('click', async (e) => {
      e.preventDefault();
      const zip = new JSZip();
      state.current.attachments_raw.forEach((att, i) => zip.file(att.filename || ('attachment-' + (i + 1) + '.bin'), att.content));
      download('attachments.zip', await zip.generateAsync({ type: 'uint8array' }), 'application/zip');
    }));
    document.querySelectorAll('.batch-link').forEach((b) => b.addEventListener('click', () => {
      state.current = state.batch.parsed[+b.getAttribute('data-idx')];
      show(renderResult(state.current, true), true);
    }));
    const back = $('back-batch');
    if (back) back.addEventListener('click', () => show(renderBatch(state.batch.rows), true));
  }

  async function handleFile(file) {
    flash('');
    $('status').textContent = 'Analyzing…';
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      if (/\.zip$/i.test(file.name)) {
        let zf;
        try { zf = await JSZip.loadAsync(buf); } catch (e) { flash('Failed to read ZIP file: ' + e.message); return; }
        const rows = [], parsed = [];
        let count = 0;
        for (const name of Object.keys(zf.files)) {
          const entry = zf.files[name];
          const base = name.split('/').pop();
          if (entry.dir || name.startsWith('__MACOSX/') || base.startsWith('._') || !/\.eml$/i.test(name)) continue;
          try {
            const p = await EML.parseEml(await entry.async('uint8array'));
            count += 1; record(p);
            parsed.push(p);
            rows.push({ file_name: name, subject: p.header_summary.subject, from_email: p.header_summary.from_email,
              attachments_count: p.attachments.length, risk_level: p.risk_level, risk_score: p.risk_score, index: parsed.length - 1 });
          } catch (e) {
            rows.push({ file_name: name, subject: '[Failed to parse]', from_email: '', attachments_count: 0, risk_level: 'N/A', risk_score: 0, index: null });
          }
        }
        if (!count) flash('ZIP file contained no .eml files.');
        state.batch = { rows, parsed };
        show(renderBatch(rows), true);
      } else {
        const p = await EML.parseEml(buf);
        record(p);
        state.current = p; state.batch = null;
        show(renderResult(p, false), true);
      }
    } catch (e) {
      flash('Failed to parse email: ' + e.message);
    } finally {
      $('status').textContent = '';
      $('file-input').value = '';
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    const zone = $('drop-zone'), input = $('file-input');
    ['dragenter', 'dragover', 'dragleave', 'drop'].forEach((ev) => zone.addEventListener(ev, (e) => { e.preventDefault(); e.stopPropagation(); }));
    ['dragenter', 'dragover'].forEach((ev) => zone.addEventListener(ev, () => zone.classList.add('highlight')));
    ['dragleave', 'drop'].forEach((ev) => zone.addEventListener(ev, () => zone.classList.remove('highlight')));
    zone.addEventListener('click', (e) => { if (e.target !== input) input.click(); });
    zone.addEventListener('drop', (e) => { const f = e.dataTransfer.files[0]; if (f) handleFile(f); });
    input.addEventListener('change', (e) => { const f = e.target.files[0]; if (f) handleFile(f); });
  });
})();
