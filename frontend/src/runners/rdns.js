/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=40';
import { escapeHtml } from '../formatters/text.js?v=40';

export async function runRdns(payload) {
  const { ip = '' } = payload && typeof payload === 'object' ? payload : {};
  const raw = await api('/api/rdns', { method: 'POST', body: JSON.stringify({ ip }) });
  const data = raw && typeof raw === 'object' ? raw : {};
  const resolvedIp = data.ip || ip || '—';
  const hostname = data.hostname || '';
  const htmlOut = hostname
    ? `<p><span class="label">${escapeHtml(resolvedIp)}</span> &rarr; <span class="ok">${escapeHtml(hostname)}</span></p>`
    : `<p><span class="label">${escapeHtml(resolvedIp)}</span> &rarr; <span class="dim">No PTR record</span></p>`;
  const rawText = `IP: ${resolvedIp}\nPTR (Reverse DNS): ${hostname || 'No PTR record'}`;
  return { html: htmlOut, summary: hostname || 'No PTR record', rawText };
}
