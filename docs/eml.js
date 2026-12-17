/*
 * eml.js - client-side EML parser and risk analysis.
 * A browser port of the parsing and scoring logic from app.py (Flask version).
 * Nothing here touches the network: files are read and analysed locally.
 */
(function (root) {
  'use strict';

  const HIGH_RISK_EXTS = new Set(['.exe', '.js', '.vbs', '.scr', '.bat', '.cmd', '.ps1', '.lnk', '.hta', '.jar', '.msi', '.html', '.htm']);
  const MEDIUM_RISK_EXTS = new Set(['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.docm', '.xlsm', '.pptm', '.zip', '.rar']);
  const SUSPICIOUS_TLDS = new Set(['.ru', '.cn', '.su', '.xyz', '.top', '.club', '.info']);
  const SHORTENER_DOMAINS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'buff.ly', 'is.gd']);

  // ---------- byte / string helpers ----------

  function bytesToBin(u8) {
    let s = '';
    const CH = 0x8000;
    for (let i = 0; i < u8.length; i += CH) s += String.fromCharCode.apply(null, u8.subarray(i, i + CH));
    return s;
  }

  function binToBytes(s) {
    const u = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i) & 255;
    return u;
  }

  function decodeBytes(u8, charset) {
    let cs = (charset || 'utf-8').trim().toLowerCase();
    if (cs === 'us-ascii' || cs === 'ascii') cs = 'utf-8';
    try { return new TextDecoder(cs).decode(u8); } catch (e) { return new TextDecoder('utf-8').decode(u8); }
  }

  function b64ToBin(s) {
    s = s.replace(/[^A-Za-z0-9+/=]/g, '');
    while (s.length % 4) s += '=';
    try { return atob(s); } catch (e) { return ''; }
  }

  function qpToBin(s, headerMode) {
    if (headerMode) s = s.replace(/_/g, ' ');
    else s = s.replace(/=\r?\n/g, '');
    return s.replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }

  // RFC 2047 encoded words: =?utf-8?B?...?= / =?utf-8?Q?...?=
  function decodeWords(v) {
    if (!v || v.indexOf('=?') === -1) return v;
    v = v.replace(/(\?=)\s+(?==\?)/g, '$1');
    return v.replace(/=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=/g, (m, cs, enc, text) => {
      const bin = enc.toLowerCase() === 'b' ? b64ToBin(text) : qpToBin(text, true);
      return decodeBytes(binToBytes(bin), cs.split('*')[0]);
    });
  }

  function decodeHeaderValue(v) {
    if (/[\x80-\xff]/.test(v)) v = decodeBytes(binToBytes(v), 'utf-8');
    return decodeWords(v).trim();
  }

  // ---------- MIME structure ----------

  function parseParams(str) {
    str = str || '';
    const semi = str.indexOf(';');
    const value = (semi === -1 ? str : str.slice(0, semi)).trim().toLowerCase();
    const rawParams = {};
    if (semi !== -1) {
      const re = /;\s*([^=;\s]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^;]*)/g;
      let m;
      const rest = str.slice(semi);
      while ((m = re.exec(rest))) {
        let val = m[2].trim();
        if (val[0] === '"') val = val.slice(1, -1).replace(/\\(.)/g, '$1');
        rawParams[m[1].toLowerCase()] = val;
      }
    }
    // RFC 2231 continuations / charset encoding
    const params = {};
    const groups = {};
    for (const k of Object.keys(rawParams)) {
      const m = k.match(/^(.+?)\*(\d+)?(\*)?$/);
      if (!m) { params[k] = rawParams[k]; continue; }
      (groups[m[1]] = groups[m[1]] || []).push({ idx: parseInt(m[2] || '0', 10), enc: !!m[3] || (!m[2] && k.endsWith('*')), val: rawParams[k] });
    }
    for (const name of Object.keys(groups)) {
      const segs = groups[name].sort((a, b) => a.idx - b.idx);
      let charset = 'utf-8';
      let out = '';
      segs.forEach((s, i) => {
        let v = s.val;
        if (s.enc) {
          if (i === 0) {
            const mm = v.match(/^([^']*)'[^']*'(.*)$/);
            if (mm) { charset = mm[1] || 'utf-8'; v = mm[2]; }
          }
          v = v.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
        }
        out += v;
      });
      params[name] = segs.some(s => s.enc) ? decodeBytes(binToBytes(out), charset) : out;
    }
    return { value, params };
  }

  function parseHeaders(headerText) {
    const unfolded = headerText.replace(/\r?\n[ \t]+/g, ' ');
    const list = [];
    for (const line of unfolded.split(/\r?\n/)) {
      const m = line.match(/^([^:\s][^:]*):[ \t]?(.*)$/);
      if (!m) continue;
      list.push([m[1].trim(), m[2]]);
    }
    return list;
  }

  function splitEntity(raw) {
    const m = raw.match(/\r?\n\r?\n/);
    if (!m) return { head: raw, body: '' };
    return { head: raw.slice(0, m.index), body: raw.slice(m.index + m[0].length) };
  }

  function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  function parseEntity(raw, depth) {
    const { head, body } = splitEntity(raw);
    const hlist = parseHeaders(head);
    const hmap = {};
    for (const [k, v] of hlist) hmap[k.toLowerCase()] = v;
    const ct = parseParams(hmap['content-type'] || 'text/plain');
    const cd = parseParams(hmap['content-disposition'] || '');
    const ent = {
      headerList: hlist,
      ctype: ct.value || 'text/plain',
      ctParams: ct.params,
      disposition: cd.value || '',
      filename: cd.params.filename || ct.params.name || null,
      cte: (hmap['content-transfer-encoding'] || '7bit').trim().toLowerCase(),
      bodyRaw: body,
      children: [],
    };
    if (ent.filename) ent.filename = decodeWords(ent.filename);
    if (ent.ctype.startsWith('multipart/') && ct.params.boundary && depth < 20) {
      const re = new RegExp('(?:^|\\r?\\n)--' + escapeRe(ct.params.boundary) + '(--)?[ \\t]*(?:\\r?\\n|$)');
      const segs = body.split(re);
      for (let i = 2; i < segs.length; i += 2) {
        if (segs[i - 1] === '--') break;
        ent.children.push(parseEntity(segs[i], depth + 1));
      }
    }
    return ent;
  }

  function entityBytes(ent) {
    if (ent.cte === 'base64') return binToBytes(b64ToBin(ent.bodyRaw));
    if (ent.cte === 'quoted-printable') return binToBytes(qpToBin(ent.bodyRaw, false));
    return binToBytes(ent.bodyRaw);
  }

  function* walk(ent) {
    yield ent;
    for (const c of ent.children) yield* walk(c);
  }

  // ---------- hashing ----------

  function md5hex(u8) {
    const K = [];
    for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
    const S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
    const n = u8.length;
    const blocks = ((n + 8) >>> 6) + 1;
    const buf = new Uint8Array(blocks * 64);
    buf.set(u8);
    buf[n] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(blocks * 64 - 8, (n << 3) >>> 0, true);
    dv.setUint32(blocks * 64 - 4, Math.floor(n / 0x20000000), true);
    let a0 = 0x67452301 | 0, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476 | 0;
    const M = new Int32Array(16);
    for (let blk = 0; blk < blocks; blk++) {
      for (let j = 0; j < 16; j++) M[j] = dv.getInt32(blk * 64 + j * 4, true);
      let a = a0, b = b0, c = c0, d = d0;
      for (let i = 0; i < 64; i++) {
        let F, g;
        if (i < 16) { F = (b & c) | (~b & d); g = i; }
        else if (i < 32) { F = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { F = b ^ c ^ d; g = (3 * i + 5) % 16; }
        else { F = c ^ (b | ~d); g = (7 * i) % 16; }
        F = (F + a + K[i] + M[g]) | 0;
        a = d; d = c; c = b;
        b = (b + ((F << S[i]) | (F >>> (32 - S[i])))) | 0;
      }
      a0 = (a0 + a) | 0; b0 = (b0 + b) | 0; c0 = (c0 + c) | 0; d0 = (d0 + d) | 0;
    }
    const out = new DataView(new ArrayBuffer(16));
    out.setInt32(0, a0, true); out.setInt32(4, b0, true); out.setInt32(8, c0, true); out.setInt32(12, d0, true);
    let hex = '';
    for (let i = 0; i < 16; i++) hex += out.getUint8(i).toString(16).padStart(2, '0');
    return hex;
  }

  async function digestHex(algo, u8) {
    const buf = await root.crypto.subtle.digest(algo, u8);
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  // ---------- analysis (mirrors app.py) ----------

  async function classifyAttachment(filename, content) {
    const name = filename || 'attachment.bin';
    const lower = name.toLowerCase();
    const ext = lower.indexOf('.') !== -1 ? lower.slice(lower.lastIndexOf('.')) : '';

    let risk_level, risk_label;
    if (HIGH_RISK_EXTS.has(ext)) { risk_level = 'High'; risk_label = 'High-risk file type'; }
    else if (MEDIUM_RISK_EXTS.has(ext)) { risk_level = 'Medium'; risk_label = 'Potentially risky document'; }
    else { risk_level = 'Low'; risk_label = 'Common file type'; }

    let file_type;
    if (ext === '.pdf') file_type = 'PDF document';
    else if (['.doc', '.docx', '.docm'].includes(ext)) file_type = 'Word document';
    else if (['.xls', '.xlsx', '.xlsm'].includes(ext)) file_type = 'Excel spreadsheet';
    else if (['.ppt', '.pptx', '.pptm'].includes(ext)) file_type = 'PowerPoint';
    else if (['.zip', '.rar'].includes(ext)) file_type = 'Archive';
    else if (['.png', '.jpg', '.jpeg', '.gif'].includes(ext)) file_type = 'Image';
    else file_type = ext ? ext.slice(1).toUpperCase() + ' file' : 'Binary file';

    const data = content || new Uint8Array(0);
    const sha256 = await digestHex('SHA-256', data);
    return {
      filename: name, ext, file_type, risk_level, risk_label,
      size: data.length,
      md5: md5hex(data),
      sha1: await digestHex('SHA-1', data),
      sha256,
      vt_url: 'https://www.virustotal.com/gui/file/' + sha256,
    };
  }

  function extractLinks(body) {
    const seen = new Set();
    const unique = [];
    for (const m of (body || '').matchAll(/https?:\/\/[^\s"'<>]+/gi)) {
      if (!seen.has(m[0])) { seen.add(m[0]); unique.push(m[0]); }
    }
    return unique.map(url => {
      let domain = '';
      try { domain = new URL(url).host.toLowerCase(); } catch (e) { domain = ''; }
      const tld = domain.indexOf('.') !== -1 ? '.' + domain.split('.').pop() : '';
      return { url, domain, tld, is_shortener: SHORTENER_DOMAINS.has(domain), is_suspicious_tld: SUSPICIOUS_TLDS.has(tld) };
    });
  }

  function parseAuthResults(headers) {
    const h = headers['Authentication-Results'] || headers['Authentication-Results-Original'] || '';
    if (!h) return { spf: 'missing', dkim: 'missing', dmarc: 'missing' };
    const low = h.toLowerCase();
    const get = mech => {
      for (const v of ['pass', 'fail', 'softfail', 'neutral', 'none']) if (low.includes(mech + '=' + v)) return v;
      return 'unknown';
    };
    return { spf: get('spf'), dkim: get('dkim'), dmarc: get('dmarc') };
  }

  function parseAddr(raw) {
    raw = (raw || '').trim();
    let m = raw.match(/^(.*?)<([^>]*)>/);
    if (m) return [m[1].trim().replace(/^"(.*)"$/, '$1').trim(), m[2].trim()];
    return raw.indexOf('@') !== -1 ? ['', raw] : ['', ''];
  }

  function buildHeaderSummary(headers) {
    const raw_from = headers['From'] || '';
    const [name, email] = parseAddr(raw_from);
    return {
      from_raw: raw_from, from_name: name, from_email: email,
      reply_to: headers['Reply-To'] || '', return_path: headers['Return-Path'] || '',
      subject: headers['Subject'] || '', date: headers['Date'] || '',
      auth: parseAuthResults(headers),
    };
  }

  function computeRisk(hs, attachments, links) {
    let score = 0;
    const reasons = [];
    const domainOf = addr => (addr.indexOf('@') !== -1 ? addr.split('@').pop().toLowerCase().replace(/>+$/, '').replace(/^>+/, '') : '');
    const fromDomain = domainOf(hs.from_email || '');
    const replyDomain = hs.reply_to ? domainOf(hs.reply_to) : '';
    if (replyDomain && replyDomain !== fromDomain) {
      score += 15;
      reasons.push(`Reply-To domain (${replyDomain}) differs from From domain (${fromDomain}).`);
    }
    for (const mech of ['spf', 'dkim', 'dmarc']) {
      const val = (hs.auth || {})[mech] || 'missing';
      if (val === 'fail' || val === 'softfail') { score += 15; reasons.push(`${mech.toUpperCase()} status: ${val}.`); }
      else if (val === 'missing' || val === 'unknown' || val === 'none') { score += 5; reasons.push(`${mech.toUpperCase()} is missing or not clearly passing.`); }
    }
    for (const a of attachments) {
      if (a.risk_level === 'High') { score += 25; reasons.push(`High-risk attachment: ${a.filename} (${a.file_type}).`); }
      else if (a.risk_level === 'Medium') { score += 10; reasons.push(`Potentially risky attachment: ${a.filename} (${a.file_type}).`); }
    }
    for (const l of links) {
      if (l.is_shortener) { score += 8; reasons.push(`URL uses shortener domain: ${l.domain}.`); }
      if (l.is_suspicious_tld) { score += 8; reasons.push(`URL uses suspicious TLD: ${l.tld} in ${l.domain}.`); }
    }
    const level = score >= 60 ? 'High' : score >= 30 ? 'Medium' : 'Low';
    return { score, level, reasons: Array.from(new Set(reasons)) };
  }

  async function parseEml(u8) {
    const root_ent = parseEntity(bytesToBin(u8), 0);

    // dict(msg.items()) semantics: later duplicates overwrite, first position kept
    const headers = {};
    for (const [k, v] of root_ent.headerList) headers[k] = decodeHeaderValue(v);

    const attachments = [];
    const attachmentsRaw = [];
    let body = '';
    let htmlBody = null;
    let textBody = '';

    for (const part of walk(root_ent)) {
      if (part.children.length) continue;
      if (part.disposition === 'attachment') {
        const payload = entityBytes(part);
        attachments.push(await classifyAttachment(part.filename, payload));
        attachmentsRaw.push({ filename: part.filename || 'attachment.bin', content: payload });
        continue;
      }
      if (part.ctype === 'text/html' && htmlBody === null) {
        htmlBody = decodeBytes(entityBytes(part), part.ctParams.charset);
      } else if (part.ctype === 'text/plain' && !textBody) {
        textBody = decodeBytes(entityBytes(part), part.ctParams.charset);
      }
    }
    const isHtml = htmlBody !== null;
    body = isHtml ? htmlBody : textBody;

    const header_summary = buildHeaderSummary(headers);
    const links = extractLinks(body);
    const risk = computeRisk(header_summary, attachments, links);

    return {
      headers, header_summary, attachments, attachments_raw: attachmentsRaw,
      is_html: isHtml, body, body_rendered: isHtml ? htmlBody : null,
      raw_content: decodeBytes(u8, 'utf-8'),
      links, risk_score: risk.score, risk_level: risk.level, risk_reasons: risk.reasons,
    };
  }

  const api = { parseEml, md5hex, decodeWords, parseParams, bytesToBin, binToBytes };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.EML = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
