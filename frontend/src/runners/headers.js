/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=40';
import { escapeHtml } from '../formatters/text.js?v=40';

export async function runHeaders() {
  const raw = await api('/api/headers', { method: 'GET' });
  const data = raw && typeof raw === 'object' ? raw : {};
  const headersObj = data.headers && typeof data.headers === 'object' && !Array.isArray(data.headers) ? data.headers : {};
  // Show every header (tool's purpose); redact secret-like values so
  // copy/share/screenshot cannot leak proxy/identity credentials.
  // Mirrors backend /api/headers redaction.
  const SECRET_SUBS = ['token', 'key', 'secret', 'password', 'passwd', 'pwd', 'auth', 'cookie', 'session', 'credential', 'signature', 'csrf', 'xsrf', 'otp', 'jwt'];
  const redactReferer = (v) => {
    const s = String(v);
    // Fragment, query, userinfo, or any encoded separator (%2f %5c %3a
    // %3b %3f %23 %40, incl. double-encoded) can hide a secret behind a
    // later decode: fail closed.
    if (/[?#@]/.test(s) || /%(?:25)*(?:3f|23|40|2f|5c|3a|3b|3d|26)/i.test(s)) return 'REDACTED';
    const kw = new Set(['reset', 'token', 'key', 'secret', 'auth', 'password', 'passwd', 'pwd', 'session', 'credential', 'otp', 'csrf', 'xsrf', 'jwt', 'signature', 'verify']);
    const parts = s.split('/').map((seg) => {
      // Path params: /app;jsessionid=SECRET, /app;csrf=SECRET, bare ;jsessionid
      if (!seg.includes(';')) return seg;
      const [base, ...params] = seg.split(';');
      const cleaned = params.map((p) => {
        const eq = p.indexOf('=');
        const name = (eq === -1 ? p : p.slice(0, eq)).toLowerCase();
        return name === 'jsessionid' || kw.has(name) || SECRET_SUBS.some((x) => name.includes(x))
          ? `${eq === -1 ? p : p.slice(0, eq)}=REDACTED`
          : p;
      });
      return [base, ...cleaned].join(';');
    });
    parts.forEach((seg, i) => {
      let decoded = seg;
      try { decoded = decodeURIComponent(seg); } catch { /* keep raw */ }
      if (kw.has(decoded.toLowerCase())) {
        let j = i + 1;
        while (j < parts.length && parts[j] === '') j++;
        if (j < parts.length) parts[j] = 'REDACTED';
      }
    });
    return parts.join('/');
  };
  const displayValue = (k, v) => {
    const key = k.toLowerCase();
    if (key === 'referer' || key === 'referrer') return redactReferer(v);
    if (key.startsWith('cf-access-') || key === 'x-amz-security-token' || SECRET_SUBS.some((s) => key.includes(s))) return 'REDACTED';
    return v;
  };
  const entries = Object.entries(headersObj)
    .filter(([, v]) => typeof v === 'string' || typeof v === 'number')
    .map(([k, v]) => [k, displayValue(k, v)]);
  const rows = entries.map(([k, v]) =>
    `<tr><th scope="row" class="nowrap">${escapeHtml(k)}</th><td>${escapeHtml(v ?? '')}</td></tr>`
  ).join('');
  const bodyHtml = entries.length
    ? `<table aria-label="Request headers"><tbody>${rows}</tbody></table>`
    : `<p class="dim">No headers captured.</p>`;
  const htmlOut =
    `<p class="label">${entries.length} header(s) sent by your browser</p>` +
    bodyHtml;
  const rawText = entries.map(([k, v]) => `${k}: ${v ?? ''}`).join('\n');
  return { html: htmlOut, summary: `${entries.length} header(s)`, rawText };
}
