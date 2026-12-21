/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=40';
import { formatLatency } from '../formatters/latency.js?v=40';
import { escapeHtml } from '../formatters/text.js?v=40';

export async function runTraceroute(payload) {
  const { host = '', max_hops = 30, location } = payload && typeof payload === 'object' ? payload : {};
  const raw = await api('/api/traceroute', {
    method: 'POST',
    body: JSON.stringify({ host, max_hops: Number(max_hops), location: location || undefined }),
  });
  const data = raw && typeof raw === 'object' ? raw : {};
  const hops = (Array.isArray(data.hops) ? data.hops : []).map((h) => (h && typeof h === 'object' ? h : {}));
  const rows = hops.map((h) => {
    const isTimeout = !h.ip;
    const ip = h.ip ? escapeHtml(h.ip) : '<span class="hop-timeout">* * * (Request Timed Out)</span>';
    const hostname = h.hostname ? escapeHtml(h.hostname) : '<span class="dim">—</span>';
    const lat = isTimeout ? '<span class="hop-timeout">*</span>' : formatLatency(h.latency_ms);
    return `<tr><td>${escapeHtml(String(h.n ?? '—'))}</td><td class="nowrap">${ip}</td><td>${hostname}</td><td class="nowrap">${lat}</td></tr>`;
  }).join('');
  const bodyHtml = hops.length
    ? `<table aria-label="Traceroute hops">` +
      `<thead><tr><th scope="col">#</th><th scope="col">IP</th><th scope="col">Host</th><th scope="col">Latency</th></tr></thead>` +
      `<tbody>${rows}</tbody></table>`
    : `<p class="dim">No hops recorded.</p>`;
  const html =
    `<p class="label">traceroute ${escapeHtml(host)} · ${hops.length} hop(s)</p>` +
    bodyHtml;
  const rawText = `traceroute to ${host}, ${hops.length} hops max\n` +
    (hops.length
      ? hops.map((h) => `${String(h.n ?? '—').padStart(2)}  ${(h.ip || '* * *').padEnd(16)}  ${(h.hostname || '—').padEnd(30)}  ${h.latency_ms != null ? h.latency_ms + ' ms' : '*'}`).join('\n')
      : '(no hops recorded)');
  return { html, summary: `${hops.length} hop(s)`, rawText };
}
