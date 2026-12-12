/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=38';
import { formatLatency } from '../formatters/latency.js?v=38';
import { escapeHtml, redactUrl } from '../formatters/text.js?v=38';

export async function runHttp(payload) {
  const { url = '', location } = payload && typeof payload === 'object' ? payload : {};
  const raw = await api('/api/http', {
    method: 'POST', body: JSON.stringify({ url, location: location || undefined }),
  });
  const data = raw && typeof raw === 'object' ? raw : {};
  const rawTargetUrl = data.url || url || '—';
  const targetUrl = rawTargetUrl === '—' ? rawTargetUrl : redactUrl(rawTargetUrl);
  const sc = typeof data.status_code === 'number' && Number.isFinite(data.status_code) ? data.status_code : null;
  const scCls = sc === null ? 'dim' : (sc >= 200 && sc < 300) ? 'ok' : (sc >= 300 && sc < 400) ? 'warn' : 'err';
  const redirects = (Array.isArray(data.redirects) ? data.redirects : []).map((r) => redactUrl(r));
  const redirChain = redirects.length
    ? redirects.map((r) => escapeHtml(r)).join(' &rarr; ')
    : '<span class="dim">none</span>';
  const tlsRow = data.tls
    ? `<tr><th scope="row">TLS</th><td>${data.tls.valid ? '<span class="ok">Valid certificate</span>' : '<span class="err">Invalid / untrusted</span>'}</td></tr>`
    : '';
  const headerObj = data.headers && typeof data.headers === 'object' && !Array.isArray(data.headers) ? data.headers : {};
  const headerEntries = Object.entries(headerObj);
  const headerRows = headerEntries.map(([k, v]) => {
    const shown = k.toLowerCase() === 'location' && v ? redactUrl(v) : (v ?? '');
    return `<tr><th scope="row" class="nowrap">${escapeHtml(k)}</th><td>${escapeHtml(shown)}</td></tr>`;
  }).join('');
  const html =
    `<p class="label">http ${escapeHtml(targetUrl)}</p>` +
    `<table aria-label="HTTP response summary"><tbody>` +
    `<tr><th scope="row">URL</th><td>${escapeHtml(targetUrl)}</td></tr>` +
    `<tr><th scope="row">Status</th><td><strong class="${scCls}">${sc ?? '—'} ${escapeHtml(data.status_text || '')}</strong></td></tr>` +
    `<tr><th scope="row">Time</th><td>${formatLatency(data.response_time_ms)}</td></tr>` +
    `<tr><th scope="row">Redirects</th><td>${redirChain}</td></tr>` +
    `${tlsRow}` +
    `</tbody></table>` +
    (headerEntries.length
      ? `<p class="label">key headers</p><table aria-label="HTTP headers"><tbody>${headerRows}</tbody></table>`
      : '');
  const rawText = `URL: ${targetUrl}\nHTTP Status: ${sc ?? '—'} ${data.status_text || ''}\nResponse Time: ${data.response_time_ms ?? '—'} ms\nRedirects: ${(redirects.length ? redirects.join(' -> ') : 'none')}\nTLS: ${data.tls ? (data.tls.valid ? 'Valid' : 'Invalid') : 'N/A'}\n\nKey Response Headers:\n` +
    headerEntries.map(([k, v]) => `${k}: ${k.toLowerCase() === 'location' && v ? redactUrl(v) : (v ?? '')}`).join('\n');
  return { html, summary: `${sc ?? '?'} · ${data.response_time_ms ?? '?'}ms`, rawText };
}
