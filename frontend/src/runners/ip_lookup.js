/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { api } from '../core/api.js?v=40';
import { escapeHtml } from '../formatters/text.js?v=40';

export async function runIpLookup(payload) {
  const { ip = '' } = payload && typeof payload === 'object' ? payload : {};
  const raw = await api(`/api/ip-lookup?ip=${encodeURIComponent(ip)}`, { method: 'GET' });
  const data = raw && typeof raw === 'object' ? raw : {};
  const fmt = (v) => v ? escapeHtml(v) : '<span class="dim">—</span>';
  const resolvedIp = data.ip || ip || '—';
  const geoParts = [data.city, data.region, data.country].filter(Boolean);
  const geoHtml = (geoParts.length ? escapeHtml(geoParts.join(', ')) : '<span class="dim">—</span>') +
    (data.continent ? ` (${escapeHtml(data.continent)})` : '');
  const geoText = (geoParts.length ? geoParts.join(', ') : '—') +
    (data.continent ? ` (${data.continent})` : '');
  const rawAsn = data.asn != null ? String(data.asn).trim() : '';
  const asnCode = rawAsn && rawAsn.toUpperCase() !== 'N/A'
    ? (rawAsn.toUpperCase().startsWith('AS') ? rawAsn : `AS${rawAsn}`)
    : '';
  const asnHtml = asnCode
    ? `${escapeHtml(asnCode)}${data.org ? ` ${escapeHtml(data.org)}` : ''}`
    : (data.org ? escapeHtml(data.org) : '<span class="dim">—</span>');
  const asnText = asnCode
    ? `${asnCode}${data.org ? ` ${data.org}` : ''}`
    : (data.org || '—');
  const tzHtml = data.timezone
    ? `${escapeHtml(data.timezone)}${data.utc ? ` (${escapeHtml(data.utc)})` : ''}`
    : (data.utc ? escapeHtml(data.utc) : '<span class="dim">—</span>');
  const tzText = data.timezone
    ? `${data.timezone}${data.utc ? ` (${data.utc})` : ''}`
    : (data.utc || '—');
  const htmlOut =
    `<p class="label">ip geolocation · ${escapeHtml(resolvedIp)}</p>` +
    `<table aria-label="IP lookup summary"><tbody>` +
    `<tr><th scope="row">IP</th><td><strong>${escapeHtml(resolvedIp)}</strong></td></tr>` +
    `<tr><th scope="row">Location</th><td>${geoHtml}</td></tr>` +
    `<tr><th scope="row">ASN</th><td>${asnHtml}</td></tr>` +
    `<tr><th scope="row">ISP</th><td>${fmt(data.isp)}</td></tr>` +
    `<tr><th scope="row">Timezone</th><td>${tzHtml}</td></tr>` +
    `</tbody></table>`;
  const rawText = `IP Address: ${resolvedIp}\nLocation: ${geoText}\nASN: ${asnText}\nISP: ${data.isp || '—'}\nTimezone: ${tzText}`;
  const sumParts = [data.city, data.country].filter(Boolean);
  return { html: htmlOut, summary: sumParts.length ? sumParts.join(', ') : '—', rawText };
}
