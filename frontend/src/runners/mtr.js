/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=38';
import { formatLatency } from '../formatters/latency.js?v=38';
import { escapeHtml } from '../formatters/text.js?v=38';

export async function runMtr(payload) {
  const { host = '', location } = payload && typeof payload === 'object' ? payload : {};
  const raw = await api('/api/mtr', {
    method: 'POST',
    body: JSON.stringify({ host, location: location || undefined }),
  });
  const data = raw && typeof raw === 'object' ? raw : {};
  const hops = (Array.isArray(data.hops) ? data.hops : []).map((h) => (h && typeof h === 'object' ? h : {}));
  const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
  const rows = hops.map((h) => {
    const ip = h.ip ? escapeHtml(h.ip) : '<span class="hop-timeout">* * *</span>';
    const hostname = h.hostname ? escapeHtml(h.hostname) : '<span class="dim">—</span>';
    const loss = isNum(h.loss_pct) ? `${Math.min(100, Math.max(0, h.loss_pct)).toFixed(1)}%` : '<span class="dim">—</span>';
    const lossCls = !isNum(h.loss_pct) ? 'dim' : h.loss_pct === 0 ? 'ok' : h.loss_pct >= 50 ? 'err' : 'warn';
    return `<tr><td>${escapeHtml(String(h.n ?? '—'))}</td><td class="nowrap">${ip}</td><td>${hostname}</td>` +
           `<td class="nowrap ${lossCls}">${loss}</td>` +
           `<td class="nowrap">${formatLatency(h.avg_ms)}</td>` +
           `<td class="nowrap">${formatLatency(h.best_ms)}</td>` +
           `<td class="nowrap">${formatLatency(h.worst_ms)}</td></tr>`;
  }).join('');
  const bodyHtml = hops.length
    ? `<table aria-label="MTR hops">` +
      `<thead><tr><th scope="col">#</th><th scope="col">IP</th><th scope="col">Host</th><th scope="col">Loss</th><th scope="col">Avg</th><th scope="col">Best</th><th scope="col">Worst</th></tr></thead>` +
      `<tbody>${rows}</tbody></table>`
    : `<p class="dim">No hops recorded.</p>`;
  const html =
    `<p class="label">mtr ${escapeHtml(host)} · ${hops.length} hop(s)</p>` +
    bodyHtml;
  const rawText = `HOST: ${host}\t\tLoss%\tAvg\tBest\tWorst\n` +
    (hops.length
      ? hops.map((h) => `${String(h.n ?? '—').padStart(2)}  ${(h.ip || '* * *').padEnd(16)}  ${(isNum(h.loss_pct) ? Math.min(100, Math.max(0, h.loss_pct)).toFixed(1) + '%' : '—').padEnd(7)}  ${isNum(h.avg_ms) ? h.avg_ms.toFixed(1) + 'ms' : '*'}  ${isNum(h.best_ms) ? h.best_ms.toFixed(1) + 'ms' : '*'}  ${isNum(h.worst_ms) ? h.worst_ms.toFixed(1) + 'ms' : '*'}`).join('\n')
      : '(no hops recorded)');
  return { html, summary: `${hops.length} hop(s)`, rawText };
}
