/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=40';
import { formatLatency } from '../formatters/latency.js?v=40';
import { escapeHtml } from '../formatters/text.js?v=40';

export async function runPing(payload) {
  const { host = '', count = 4, location } = payload && typeof payload === 'object' ? payload : {};
  const raw = await api('/api/ping', {
    method: 'POST',
    body: JSON.stringify({ host, count: Number(count), location: location || undefined }),
  });
  const data = raw && typeof raw === 'object' ? raw : {};
  const lossPct = typeof data.loss_pct === 'number' && Number.isFinite(data.loss_pct) ? Math.min(100, Math.max(0, data.loss_pct)) : null;
  const loss = lossPct !== null ? `${lossPct.toFixed(1)}%` : '—';
  const lossClass = lossPct === null ? 'dim' : lossPct === 0 ? 'ok' : lossPct >= 50 ? 'err' : 'warn';
  const sent = data.packets_sent ?? '—';
  const recv = data.packets_recv ?? '—';
  const rawDetails = typeof data.raw === 'string' && data.raw
    ? `<details><summary class="label">raw output</summary><pre>${escapeHtml(data.raw)}</pre></details>`
    : '';
  const html =
    `<p class="label">ping ${escapeHtml(host)}</p>` +
    `<table aria-label="Ping summary"><tbody>` +
    `<tr><th scope="row">sent</th><td>${escapeHtml(String(sent))}</td>` +
    `    <th scope="row">received</th><td>${escapeHtml(String(recv))}</td></tr>` +
    `<tr><th scope="row">loss</th><td class="${lossClass}">${loss}</td>` +
    `    <th scope="row">min</th><td>${formatLatency(data.min)}</td></tr>` +
    `<tr><th scope="row">avg</th><td>${formatLatency(data.avg)}</td>` +
    `    <th scope="row">max</th><td>${formatLatency(data.max)}</td></tr>` +
    `</tbody></table>` +
    rawDetails;
  const rawText = typeof data.raw === 'string' && data.raw ? data.raw.trim() :
    `--- ${host} ping statistics ---\n${sent} packets transmitted, ${recv} received, ${loss} packet loss\nrtt min/avg/max = ${data.min ?? '—'}/${data.avg ?? '—'}/${data.max ?? '—'} ms`;
  const avgSummary = data.avg !== undefined && data.avg !== null && data.avg !== '' ? `${data.avg}ms` : '—';
  return { html, summary: `${recv}/${sent} · ${avgSummary}`, rawText };
}
