/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { LS_KEYS, safeGetStorage, safeSetStorage } from '../config.js?v=40';
import { api } from '../core/api.js?v=40';
import { isValidIp } from '../formatters/text.js?v=40';
import { checkServerAuth } from './auth_dialog.js?v=40';

let hasLoadedIp = false;
let deferredForAuthPolicy = false;
let ipAbortController = null;

function isCopyableIpValue(text) {
  const v = (text || '').trim();
  return Boolean(
    v &&
    v !== '—' &&
    v !== 'n/a' &&
    v !== 'Probing…' &&
    v !== 'detecting…' &&
    v !== 'unavailable' &&
    !v.startsWith('No IPv6 route')
  );
}

function syncIpCopyButtons() {
  document.querySelectorAll('.copy-btn[data-copy-target]').forEach((btn) => {
    const field = document.querySelector(`[data-field="${btn.dataset.copyTarget}"]`);
    const copyable = field ? isCopyableIpValue(field.textContent) : false;
    btn.disabled = !copyable;
  });
  const summary = document.querySelector('[data-ip-summary]');
  const summaryCopyBtn = document.querySelector('.ip-summary-copy');
  if (summary) {
    const v4 = document.querySelector('[data-field="ipv4"]')?.textContent?.trim() || '';
    const v6 = document.querySelector('[data-field="ipv6"]')?.textContent?.trim() || '';
    const isp = document.querySelector('[data-field="isp"]')?.textContent?.trim() || '';
    const asn = document.querySelector('[data-field="asn"]')?.textContent?.trim() || '';
    const loc = document.querySelector('[data-field="location"]')?.textContent?.trim() || '';
    const ipTarget = isCopyableIpValue(v4) ? 'ipv4' : (isCopyableIpValue(v6) ? 'ipv6' : '');
    const ip = ipTarget === 'ipv4' ? v4 : (ipTarget === 'ipv6' ? v6 : '');
    if (summaryCopyBtn) {
      summaryCopyBtn.dataset.copyTarget = ipTarget || 'ipv4';
      summaryCopyBtn.disabled = !ipTarget;
    }
    const parts = [];
    if (ip) parts.push(ip);
    if (isCopyableIpValue(isp)) {
      const asnFmt = isCopyableIpValue(asn) && asn.toUpperCase() !== 'N/A'
        ? (asn.toUpperCase().startsWith('AS') ? ` (${asn})` : ` (AS${asn})`)
        : '';
      parts.push(`${isp}${asnFmt}`);
    }
    if (isCopyableIpValue(loc)) parts.push(loc);
    summary.textContent = parts.join(' | ');
  }
}

function resetIpFields(ipFields) {
  if (ipFields.ipv4) ipFields.ipv4.innerHTML = '<span class="dim">Probing…</span>';
  if (ipFields.ipv6) ipFields.ipv6.innerHTML = '<span class="dim">Probing…</span>';
  if (ipFields.isp) ipFields.isp.innerHTML = '<span class="dim">n/a</span>';
  if (ipFields.asn) ipFields.asn.innerHTML = '<span class="dim">n/a</span>';
  if (ipFields.location) ipFields.location.innerHTML = '<span class="dim">n/a</span>';
  syncIpCopyButtons();
}

export async function loadIp() {
  if (ipAbortController) {
    ipAbortController.abort();
  }
  const controller = new AbortController();
  ipAbortController = controller;
  hasLoadedIp = true;
  deferredForAuthPolicy = false;

  const ipStatus = document.querySelector('[data-ip-status]');
  const ipFields = {
    ipv4: document.querySelector('[data-field="ipv4"]'),
    ipv6: document.querySelector('[data-field="ipv6"]'),
    isp: document.querySelector('[data-field="isp"]'),
    asn: document.querySelector('[data-field="asn"]'),
    location: document.querySelector('[data-field="location"]'),
  };

  resetIpFields(ipFields);

  if (ipStatus) {
    ipStatus.textContent = 'Resolving endpoints…';
    ipStatus.removeAttribute('data-state');
  }

  try {
    if (!safeGetStorage(LS_KEYS.token) && (await checkServerAuth())) {
      if (ipAbortController !== controller || controller.signal.aborted) return;
      hasLoadedIp = false;
      deferredForAuthPolicy = true;
      if (ipFields.ipv4) ipFields.ipv4.innerHTML = '<span class="dim">n/a</span>';
      if (ipFields.ipv6) ipFields.ipv6.innerHTML = '<span class="dim">n/a</span>';
      syncIpCopyButtons();
      if (ipStatus) {
        ipStatus.textContent = 'Auth required';
        ipStatus.dataset.state = 'warn';
      }
      return;
    }

    const rawData = await api('/api/ip', { signal: controller.signal });
    if (ipAbortController !== controller || controller.signal.aborted) return;
    const data = rawData && typeof rawData === 'object' ? rawData : {};

    if (typeof data.ip === 'string' && data.ip) {
      if (data.ip.includes(':')) {
        if (ipFields.ipv6) ipFields.ipv6.textContent = data.ip;
      } else {
        if (ipFields.ipv4) ipFields.ipv4.textContent = data.ip;
      }
    }
    if (ipFields.isp) ipFields.isp.textContent = data.isp || 'n/a';
    if (ipFields.asn) ipFields.asn.textContent = data.asn || 'n/a';
    const loc = [data.city, data.country].filter(Boolean).join(', ');
    if (ipFields.location) ipFields.location.textContent = loc || 'n/a';
    const dual = await probeDualStackIps(controller.signal);
    if (ipAbortController !== controller || controller.signal.aborted) return;

    const wanIp = dual.ipv4 || dual.ipv6;
    if (data.asn === 'N/A' && wanIp) {
      try {
        const rawGeo = await api(`/api/ip-lookup?ip=${encodeURIComponent(wanIp)}`, { signal: controller.signal });
        if (ipAbortController !== controller || controller.signal.aborted) return;
        const geo = rawGeo && typeof rawGeo === 'object' ? rawGeo : {};
        if (geo.isp && ipFields.isp) ipFields.isp.textContent = geo.isp;
        if (geo.asn !== undefined && geo.asn !== null && geo.asn !== '' && ipFields.asn) {
          ipFields.asn.textContent = String(geo.asn);
        }
        const geoLoc = [geo.city, geo.country].filter(Boolean).join(', ');
        if (geoLoc && ipFields.location) ipFields.location.textContent = geoLoc;
      } catch {}
    }
    if (ipStatus) {
      ipStatus.textContent = 'OK';
      ipStatus.dataset.state = 'ok';
    }
    syncIpCopyButtons();
  } catch (err) {
    if (ipAbortController !== controller || controller.signal.aborted || err.isAbort || err.name === 'AbortError') {
      return;
    }
    hasLoadedIp = false;
    if (ipFields.ipv4) ipFields.ipv4.innerHTML = '<span class="dim">unavailable</span>';
    if (ipFields.ipv6) ipFields.ipv6.innerHTML = '<span class="dim">unavailable</span>';
    if (ipFields.isp) ipFields.isp.innerHTML = '<span class="dim">n/a</span>';
    if (ipFields.asn) ipFields.asn.innerHTML = '<span class="dim">n/a</span>';
    if (ipFields.location) ipFields.location.innerHTML = '<span class="dim">n/a</span>';
    syncIpCopyButtons();
    if (ipStatus) {
      ipStatus.textContent = err.code || 'error';
      ipStatus.dataset.state = 'err';
    }
  } finally {
    if (ipAbortController === controller) {
      ipAbortController = null;
    }
  }
}

// A transient healthz failure makes loadIp fail closed ("Auth required")
// even on a public server. When the policy check later resolves, retry
// once instead of leaving the card dead until expand/token-save.
// Guards: a load already in flight will proceed on its own; a collapsed
// card loads on expand; required-without-token would just fail again.
export function retryLoadIpAfterAuth(authState) {
  if (!deferredForAuthPolicy || hasLoadedIp || ipAbortController) return;
  if (authState === 'required' && !safeGetStorage(LS_KEYS.token)) return;
  const ipCard = document.querySelector('.ip-card');
  if (!ipCard || ipCard.dataset.collapsed === 'true' ||
      document.documentElement.dataset.ipCollapsed === 'true') return;
  loadIp();
}

function parseValidDualStackIp(raw, isV4) {
  if (typeof raw !== 'string') return null;
  const ip = raw.trim();
  if (!ip) return null;
  if (isV4) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && isValidIp(ip) ? ip : null;
  }
  return ip.includes(':') && isValidIp(ip) ? ip : null;
}

async function fetchDualStack(v4or6, parentSignal) {
  const isV4 = v4or6 === 'ipv4';
  const primaryUrl = isV4 ? 'https://ipv4.icanhazip.com' : 'https://ipv6.icanhazip.com';
  const fallbackUrl = isV4 ? 'https://api4.ipify.org?format=json' : 'https://api6.ipify.org?format=json';
  const timeoutSignal = AbortSignal.timeout(3500);
  const signal = parentSignal && AbortSignal.any ? AbortSignal.any([parentSignal, timeoutSignal]) : timeoutSignal;

  try {
    const res = await fetch(primaryUrl, { signal });
    if (res.ok) {
      const parsed = parseValidDualStackIp(await res.text(), isV4);
      if (parsed) return parsed;
    }
  } catch {}

  if (parentSignal && parentSignal.aborted) return null;

  try {
    const fallbackTimeout = AbortSignal.timeout(3500);
    const fbSignal = parentSignal && AbortSignal.any ? AbortSignal.any([parentSignal, fallbackTimeout]) : fallbackTimeout;
    const res = await fetch(fallbackUrl, { signal: fbSignal });
    if (res.ok) {
      const data = await res.json();
      const parsed = parseValidDualStackIp(data && data.ip, isV4);
      if (parsed) return parsed;
    }
  } catch {}

  return null;
}

export async function probeDualStackIps(parentSignal) {
  const ipFields = {
    ipv4: document.querySelector('[data-field="ipv4"]'),
    ipv6: document.querySelector('[data-field="ipv6"]'),
  };

  let discoveredV4 = null;
  let discoveredV6 = null;
  await Promise.allSettled([
    fetchDualStack('ipv4', parentSignal).then((ip) => {
      if (parentSignal && parentSignal.aborted) return;
      discoveredV4 = ip;
      if (ip && ipFields.ipv4) {
        ipFields.ipv4.textContent = ip;
      } else if (ipFields.ipv4 && (!ipFields.ipv4.textContent || ipFields.ipv4.textContent === 'Probing…' || ipFields.ipv4.textContent === 'detecting…')) {
        ipFields.ipv4.innerHTML = '<span class="dim">n/a</span>';
      }
    }),
    fetchDualStack('ipv6', parentSignal).then((ip) => {
      if (parentSignal && parentSignal.aborted) return;
      discoveredV6 = ip;
      if (ip && ipFields.ipv6) {
        ipFields.ipv6.textContent = ip;
      } else if (ipFields.ipv6 && (!ipFields.ipv6.textContent || ipFields.ipv6.textContent === 'Probing…' || ipFields.ipv6.textContent === 'detecting…')) {
        ipFields.ipv6.innerHTML = '<span class="dim">No IPv6 route</span>';
      }
    }),
  ]);
  syncIpCopyButtons();
  return { ipv4: discoveredV4, ipv6: discoveredV6 };
}

function syncIpCollapseState(ipCard, collapseButton, ipGrid, isCollapsed) {
  ipCard.dataset.collapsed = String(isCollapsed);
  document.documentElement.dataset.ipCollapsed = String(isCollapsed);
  if (collapseButton) collapseButton.setAttribute('aria-expanded', String(!isCollapsed));
  if (ipGrid) ipGrid.inert = isCollapsed;
}

export function initIpCard() {
  const ipCard = document.querySelector('.ip-card');
  if (!ipCard) return;

  const collapseButton = ipCard.querySelector('.collapse-btn');
  const ipGrid = ipCard.querySelector('[data-ip-grid]');
  const storedCollapsed = safeGetStorage(LS_KEYS.ipCollapsed);
  const isInitialCollapsed = storedCollapsed !== 'false';
  syncIpCollapseState(ipCard, collapseButton, ipGrid, isInitialCollapsed);

  if (collapseButton) {
    collapseButton.addEventListener('click', () => {
      const isCollapsed = document.documentElement.dataset.ipCollapsed === 'true' || ipCard.dataset.collapsed === 'true';
      const nextCollapsed = !isCollapsed;
      syncIpCollapseState(ipCard, collapseButton, ipGrid, nextCollapsed);
      safeSetStorage(LS_KEYS.ipCollapsed, String(nextCollapsed));

      if (!nextCollapsed && !hasLoadedIp) {
        loadIp();
      }
    });
  }

  syncIpCopyButtons();
  loadIp();
}
