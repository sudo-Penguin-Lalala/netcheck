/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=38';
import { escapeHtml } from '../formatters/text.js?v=38';

export async function runWhois(payload) {
  const { target = '' } = payload && typeof payload === 'object' ? payload : {};
  const raw = await api('/api/whois', { method: 'POST', body: JSON.stringify({ target }) });
  const data = raw && typeof raw === 'object' ? raw : {};
  const nameservers = (Array.isArray(data.nameservers) ? data.nameservers : []).filter((n) => typeof n === 'string' || typeof n === 'number');
  const ns = nameservers.map((n) => escapeHtml(n)).join('<br>') || '<span class="dim">—</span>';
  const fmt = (v) => v ? escapeHtml(Array.isArray(v) ? v[0] : v) : '<span class="dim">—</span>';
  const rawDetails = typeof data.raw === 'string' && data.raw
    ? `<details><summary class="label">raw record</summary><pre>${escapeHtml(data.raw)}</pre></details>`
    : '';
  const htmlOut =
    `<table aria-label="WHOIS summary"><tbody>` +
    `<tr><th scope="row">Registrar</th><td>${fmt(data.registrar)}</td></tr>` +
    `<tr><th scope="row">Created</th><td>${fmt(data.created)}</td></tr>` +
    `<tr><th scope="row">Expires</th><td>${fmt(data.expires)}</td></tr>` +
    `<tr><th scope="row">Name servers</th><td>${ns}</td></tr>` +
    `</tbody></table>` +
    rawDetails;
  const plain = (v) => (v ? String(Array.isArray(v) ? v[0] : v) : '—');
  const rawText = typeof data.raw === 'string' && data.raw ? data.raw.trim() :
    `Domain: ${target}\nRegistrar: ${plain(data.registrar)}\nCreated: ${plain(data.created)}\nExpires: ${plain(data.expires)}\nName Servers:\n${nameservers.join('\n')}`;
  return { html: htmlOut, summary: plain(data.registrar) !== '—' ? plain(data.registrar) : target, rawText };
}
