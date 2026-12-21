/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=40';
import { escapeHtml, formatDate } from '../formatters/text.js?v=40';

export async function runSsl(payload) {
  const { host: rawHost = '', port = 443, location } = payload && typeof payload === 'object' ? payload : {};
  const host = typeof rawHost === 'string' ? rawHost : '';
  const portNum = Number(port) || 443;
  const raw = await api('/api/ssl', {
    method: 'POST',
    body: JSON.stringify({ host, port: portNum, location: location || undefined }),
  });
  const data = raw && typeof raw === 'object' ? raw : {};
  const days = data.days_remaining;
  const daysDisplay = typeof days === 'number' && Number.isFinite(days) ? days : '—';
  let cls = 'ok';
  if (data.expired) cls = 'expired';
  else if (typeof days === 'number' && days <= 30) cls = 'warn';
  else if (daysDisplay === '—') cls = 'dim';
  const san = (Array.isArray(data.san) ? data.san : []).filter((s) => typeof s === 'string' || typeof s === 'number');
  const sanList = san.map(escapeHtml).join('<br>') || '<span class="dim">—</span>';
  const commonName = (data.subject && data.subject.commonName) || '—';
  const issuerName = (data.issuer && data.issuer.organizationName) || '—';
  const htmlOut =
    `<table aria-label="SSL certificate"><tbody>` +
    `<tr><th scope="row">Host</th><td>${escapeHtml(host.includes(':') && !host.startsWith('[') ? `[${host}]` : host)}:${portNum}</td></tr>` +
    `<tr><th scope="row">Common name</th><td>${escapeHtml(commonName)}</td></tr>` +
    `<tr><th scope="row">Issuer</th><td>${escapeHtml(issuerName)}</td></tr>` +
    `<tr><th scope="row">Valid from</th><td>${escapeHtml(formatDate(data.valid_from))}</td></tr>` +
    `<tr><th scope="row">Valid until</th><td>${escapeHtml(formatDate(data.valid_until))}</td></tr>` +
    `<tr><th scope="row">Days remaining</th><td class="${cls}"><strong>${escapeHtml(String(daysDisplay))}</strong>${data.expired ? ' (expired)' : ''}</td></tr>` +
    `<tr><th scope="row">SAN</th><td>${sanList}</td></tr>` +
    `</tbody></table>`;
  const rawText = `Host: ${host}:${portNum}\nCommon Name: ${commonName}\nIssuer: ${issuerName}\nValid From: ${formatDate(data.valid_from)}\nValid Until: ${formatDate(data.valid_until)}\nDays Remaining: ${daysDisplay} (${data.expired ? 'EXPIRED' : 'NOT EXPIRED (chain/hostname not verified here)'})\nSubject Alternative Names (SAN):\n${san.join('\n')}`;
  const summary = data.expired ? 'expired' : (daysDisplay === '—' ? '—' : `${daysDisplay}d left`);
  return { html: htmlOut, summary, rawText };
}
