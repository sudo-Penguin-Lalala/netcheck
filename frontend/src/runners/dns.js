/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=38';
import { escapeHtml } from '../formatters/text.js?v=38';

export async function runDns(payload) {
  const { host = '', type = 'A' } = payload && typeof payload === 'object' ? payload : {};
  const raw = await api('/api/dns', { method: 'POST', body: JSON.stringify({ host, type }) });
  const data = raw && typeof raw === 'object' ? raw : {};
  const records = (Array.isArray(data.records) ? data.records : []).filter((r) => typeof r === 'string' || typeof r === 'number');
  const ttl = data.ttl ?? '—';
  const resolver = data.resolver || '—';
  const rows = records.map((r) => `<tr><td>${escapeHtml(r)}</td></tr>`).join('');
  const tableHtml = records.length
    ? `<table aria-label="DNS records"><tbody>${rows}</tbody></table>`
    : `<p class="dim">No ${escapeHtml(type)} records found.</p>`;
  const html =
    `<p class="label">${escapeHtml(type)} records for ${escapeHtml(host)}` +
    ` <span class="dim">· ttl ${escapeHtml(String(ttl))}s · resolver ${escapeHtml(resolver)}</span></p>` +
    tableHtml;
  const rawRecords = records.length
    ? records.map((r) => `${host}.\t${ttl}\tIN\t${type}\t${r}`).join('\n')
    : ';; No records found';
  const rawText = `${rawRecords}\n\n;; Resolver: ${resolver}\n;; TTL: ${ttl}s`;
  return { html, summary: `${records.length} ${type} record(s)`, rawText };
}
