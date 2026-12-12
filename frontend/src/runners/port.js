/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=38';
import { escapeHtml } from '../formatters/text.js?v=38';

export async function runPort(payload) {
  const { host: rawHost = '', port = 443, timeout = 3, location } = payload && typeof payload === 'object' ? payload : {};
  const host = typeof rawHost === 'string' ? rawHost : '';
  const portNum = Number(port) || 443;
  const raw = await api('/api/port', {
    method: 'POST',
    body: JSON.stringify({ host, port: portNum, timeout: Number(timeout) || 3, location: location || undefined }),
  });
  const data = raw && typeof raw === 'object' ? raw : {};
  const status = typeof data.status === 'string' && data.status ? data.status : 'unknown';
  const portDisplay = data.port ?? portNum;
  const cls = status === 'open' ? 'ok' : status === 'timeout' ? 'warn' : 'err';
  const statusLabel = status === 'open'
    ? 'OPEN'
    : status === 'timeout'
    ? `TIMEOUT / FILTERED? (no response within ${timeout || 3}s)`
    : status === 'closed'
    ? 'CLOSED / REFUSED'
    : `${status.toUpperCase()} (Unexpected port probe status)`;
  const html =
    `<p><span class="label">${escapeHtml(host.includes(':') && !host.startsWith('[') ? `[${host}]` : host)}:${escapeHtml(String(portDisplay))}</span> &rarr; ` +
    `<span class="${cls}"><strong>${escapeHtml(statusLabel)}</strong></span></p>`;
  const rawText = `PORT CHECK\nTarget: ${host}:${portDisplay}\nStatus: ${status.toUpperCase()}\nDetails: ${statusLabel}`;
  return { html, summary: `${host}:${portDisplay} ${status.toUpperCase()}`, rawText };
}
