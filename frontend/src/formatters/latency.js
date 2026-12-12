/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { escapeHtml } from './text.js?v=38';

export function latencyBand(ms) {
  if (ms === '' || ms === null || ms === undefined) return 'high';
  const num = Number(ms);
  if (!Number.isFinite(num)) return 'high';
  if (num < 50) return 'low';
  if (num <= 150) return 'mid';
  return 'high';
}

export function formatLatency(ms) {
  if (ms === '' || ms === null || ms === undefined) return '<span class="dim">—</span>';
  const num = Number(ms);
  if (!Number.isFinite(num)) return `<span class="dim">${escapeHtml(String(ms))}</span>`;
  const band = latencyBand(num);
  return `<span class="latency-val" data-latency-band="${band}">${num.toFixed(1)} ms</span>`;
}
