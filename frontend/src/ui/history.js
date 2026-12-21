/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { LS_KEYS, safeGetStorage, safeRemoveStorage, safeSetStorage } from '../config.js?v=40';
import { state } from '../core/state.js?v=40';
import { formatHostPort, hasSecretSeparator, isValidIp, parseHostPort, redactUrl } from '../formatters/text.js?v=40';
import { selectTab } from './tabs.js?v=40';
import { showToast } from './toast.js?v=40';

export const HISTORY_MAX = 50;

let memoryHistory = null;

export function loadHistory() {
  if (memoryHistory !== null) return memoryHistory;
  try {
    const raw = safeGetStorage(LS_KEYS.history);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const entries = parsed.filter(
      (h) => h && typeof h === 'object' && typeof h.tool === 'string' && typeof h.input === 'string',
    );
    // Scrub secrets stored by older versions, every tool, fail closed:
    // allowlisted payload keys/location only, non-object payload dropped,
    // location suffix kept only for known probe codes, suspicious result
    // dropped whole. Literal/encoded ; \\ / ? # @ never survives in input.
    const LOCATIONS = new Set(['world', 'NA', 'EU', 'AS', 'SA', 'AF', 'OC']);
    const PAYLOAD_KEYS = new Set(['host', 'target', 'ip', 'url', 'type', 'count', 'max_hops', 'port', 'timeout', 'location']);
    const DNS_TYPES = new Set(['A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT', 'CAA', 'DS', 'DNSKEY', 'HTTPS', 'SVCB']);
    let changed = false;
    for (const h of entries) {
      if (h.payload !== undefined && (!h.payload || typeof h.payload !== 'object' || Array.isArray(h.payload))) {
        delete h.payload;
        changed = true;
      } else if (h.payload) {
        const next = {};
        for (const [k, v] of Object.entries(h.payload)) {
          if (!PAYLOAD_KEYS.has(k)) continue;
          if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') continue;
          if (k === 'location') {
            if (LOCATIONS.has(String(v))) next[k] = String(v);
          } else if (typeof v !== 'string') {
            if (['count', 'max_hops', 'port', 'timeout'].includes(k) && typeof v === 'number' && Number.isFinite(v)) {
              next[k] = String(v);
            }
          } else if (k === 'url') {
            next[k] = redactUrl(v);
          } else if (k === 'host' || k === 'target') {
            const parsed = parseHostPort(v);
            if (!parsed.error) {
              if (h.tool === 'ssl' || h.tool === 'port') {
                next[k] = parsed.host;
                if (parsed.port !== null) next.port = String(parsed.port);
              } else {
                next[k] = parsed.port === null ? parsed.host : formatHostPort(parsed.host, parsed.port);
              }
            }
          } else if (k === 'ip') {
            if (isValidIp(v)) next[k] = v;
          } else if (k === 'type') {
            if (DNS_TYPES.has(v.toUpperCase())) next[k] = v.toUpperCase();
          } else if (k === 'timeout') {
            // Decimal timeout (0.1–10s) must survive scrub/rerun.
            const n = Number(v);
            if (/^\d+(?:\.\d+)?$/.test(v) && n >= 0.1 && n <= 10) next[k] = v;
          } else if (/^\d+$/.test(v)) {
            next[k] = v;
          }
        }
        if (JSON.stringify(next) !== JSON.stringify(h.payload)) {
          h.payload = next;
          changed = true;
        }
      }
      if (h.result !== undefined && typeof h.result !== 'string') { h.result = ''; changed = true; }
      else if (typeof h.result === 'string' && (
        hasSecretSeparator(h.result) ||
        /https?:\/\//i.test(h.result) ||
        /\b(?:bearer|basic)\s+\S+/i.test(h.result) ||
        /\b(?:token|secret|password|passwd|pwd|api[-_]?key|access[-_]?key|private[-_]?key|session|cookie|authorization|signature|auth[-_]?code|otp)\s*[:=]\s*\S+/i.test(h.result) ||
        /(?:^|[\s"'(])\/(?:reset|verify|confirm|invite|token|secret|auth|otp|code|key|session)\/[^\s"'<>)]+/i.test(h.result) ||
        /(?:^|\s)[A-Za-z0-9_-]{32,}(?:$|\s)/.test(h.result)
      )) { h.result = ''; changed = true; }
      // Input: preserve only allowlisted location suffix; reconstruct core
      // per tool from validated tokens, everything else redacted/dropped.
      let core = h.input.trim();
      let suffix = '';
      const locMatch = core.match(/\s+\(([^)]*)\)$/);
      if (locMatch) {
        if (LOCATIONS.has(locMatch[1]) && locMatch[1] !== 'world') suffix = locMatch[0];
        core = core.slice(0, -locMatch[0].length).trim();
      }
      let scrubbed;
      if (h.tool === 'http') {
        scrubbed = redactUrl(core.split(/\s+/)[0] || '') || '(redacted)';
      } else if (h.tool === 'ssl' || h.tool === 'port') {
        const parsed = parseHostPort(core.split(/\s+/)[0] || '');
        scrubbed = parsed.error ? '(redacted)' : formatHostPort(parsed.host, parsed.port || 443);
      } else if (h.tool === 'dns') {
        const [host, type] = core.split(/\s+/);
        const parsed = parseHostPort(host || '');
        scrubbed = parsed.error ? '(redacted)' : parsed.host + (type && DNS_TYPES.has(type.toUpperCase()) ? ` ${type.toUpperCase()}` : '');
      } else if (h.tool === 'ping') {
        const m = core.match(/^(\S+)(?:\s*×(\d+))?$/);
        const parsed = m ? parseHostPort(m[1]) : { error: true };
        scrubbed = parsed.error ? '(redacted)' : parsed.host + (m[2] ? ` ×${m[2]}` : '');
      } else if (h.tool === 'traceroute') {
        const m = core.match(/^(\S+)(?:\s*\/\s*(\d+)h)?$/);
        const parsed = m ? parseHostPort(m[1]) : { error: true };
        scrubbed = parsed.error ? '(redacted)' : parsed.host + (m[2] ? ` / ${m[2]}h` : '');
      } else if (h.tool === 'rdns' || h.tool === 'ip-lookup') {
        scrubbed = isValidIp(core) ? core : '(redacted)';
      } else if (h.tool === 'headers') {
        scrubbed = 'browser headers';
      } else {
        const parsed = parseHostPort(core.split(/\s+/)[0] || '');
        scrubbed = parsed.error || /\s/.test(core) ? (parsed.error ? '(redacted)' : parsed.host) : parsed.host;
      }
      const nextInput = scrubbed + suffix;
      if (nextInput !== h.input) { h.input = nextInput; changed = true; }
    }
    if (changed) saveHistory(entries);
    return entries;
  } catch {
    return [];
  }
}

export function saveHistory(arr) {
  const trimmed = arr.slice(0, HISTORY_MAX);
  const ok = safeSetStorage(LS_KEYS.history, JSON.stringify(trimmed));
  memoryHistory = ok ? null : trimmed;
  return ok;
}

export function pushHistory(entry) {
  const arr = [entry, ...loadHistory().filter((h) => !(h.tool === entry.tool && h.input === entry.input))];
  saveHistory(arr);
  renderHistory();
}

function formatTime(ts) {
  try {
    if (ts === null || ts === undefined || ts === '') return '--:--:--';
    const date = new Date(ts);
    if (!Number.isFinite(date.getTime())) return '--:--:--';
    return new Intl.DateTimeFormat(undefined, {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }).format(date);
  } catch {
    return '--:--:--';
  }
}

const PAYLOAD_FIELD_MAP = {
  dns: { host: 'dns-host', type: 'dns-type' },
  ping: { host: 'ping-host', count: 'ping-count', location: 'ping-location' },
  traceroute: { host: 'trace-host', max_hops: 'trace-max', location: 'trace-location' },
  mtr: { host: 'mtr-host', location: 'mtr-location' },
  port: { host: 'port-host', port: 'port-port', timeout: 'port-timeout', location: 'port-location' },
  rdns: { ip: 'rdns-ip' },
  whois: { target: 'whois-target' },
  ssl: { host: 'ssl-host', port: 'ssl-port', location: 'ssl-location' },
  'ip-lookup': { ip: 'ipl-host' },
  http: { url: 'http-url', location: 'http-location' },
};

function setFieldValue(id, value) {
  if (value === undefined || value === null) return;
  const el = document.getElementById(id);
  if (el) el.value = String(value);
}

// Rerun must never inherit stale field values: a payload missing a field
// (scrubbed secret host, legacy entry) would otherwise probe whatever
// target the user typed last. Reset every mapped field to its HTML
// default first, then populate what the entry actually carries.
function resetToolFields(tool) {
  const fieldMap = PAYLOAD_FIELD_MAP[tool];
  if (!fieldMap) return;
  for (const id of Object.values(fieldMap)) {
    const el = document.getElementById(id);
    if (!el) continue;
    el.removeAttribute?.('aria-invalid');
    if (el.tagName === 'SELECT') {
      const def = Array.from(el.options).find((o) => o.defaultSelected) || el.options[0];
      el.value = def ? def.value : '';
    } else {
      el.value = el.defaultValue ?? '';
    }
  }
}

function syncHistoryHostPort(tool) {
  if (tool !== 'ssl' && tool !== 'port') return;
  const hostEl = document.getElementById(tool === 'ssl' ? 'ssl-host' : 'port-host');
  const portEl = document.getElementById(tool === 'ssl' ? 'ssl-port' : 'port-port');
  if (!hostEl) return;
  const parsed = parseHostPort(hostEl.value);
  if (parsed.error) return;
  hostEl.value = parsed.host;
  if (portEl && parsed.port !== null) portEl.value = String(parsed.port);
}

function parseLegacyHostPortInput(input) {
  const s = input.replace(/\s+\([^)]*\)$/, '').trim();
  const bracket = s.match(/^\[(.+)\]:(\d+)$/);
  if (bracket) return { host: bracket[1], port: bracket[2] };
  const idx = s.lastIndexOf(':');
  if (idx > 0 && !s.slice(0, idx).includes(':') && /^\d+$/.test(s.slice(idx + 1))) {
    return { host: s.slice(0, idx), port: s.slice(idx + 1) };
  }
  return { host: s, port: null };
}

export function populateFromHistory(h) {
  if (!h || typeof h !== 'object') return;
  const { tool, input, payload } = h;

  resetToolFields(tool);

  if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
    const fieldMap = PAYLOAD_FIELD_MAP[tool];
    if (fieldMap) {
      for (const [key, id] of Object.entries(fieldMap)) {
        if (key in payload) {
          setFieldValue(id, payload[key] ?? '');
        }
      }
      syncHistoryHostPort(tool);
      return;
    }
  }

  if (typeof input !== 'string') return;
  if (tool === 'dns') {
    const [host, type] = input.split(/\s+/);
    if (host) setFieldValue('dns-host', host);
    if (type) setFieldValue('dns-type', type);
  } else if (tool === 'ping') {
    const m = input.match(/^(\S+)\s*×(\d+)$/);
    if (m) {
      setFieldValue('ping-host', m[1]);
      setFieldValue('ping-count', m[2]);
    } else {
      setFieldValue('ping-host', input);
    }
  } else if (tool === 'traceroute') {
    setFieldValue('trace-host', input);
  } else if (tool === 'port') {
    const { host, port } = parseLegacyHostPortInput(input);
    setFieldValue('port-host', host);
    if (port !== null) setFieldValue('port-port', port);
  } else if (tool === 'rdns') {
    setFieldValue('rdns-ip', input);
  } else if (tool === 'whois') {
    setFieldValue('whois-target', input);
  } else if (tool === 'ssl') {
    const { host, port } = parseLegacyHostPortInput(input);
    setFieldValue('ssl-host', host);
    if (port !== null) setFieldValue('ssl-port', port);
  } else if (tool === 'mtr') {
    setFieldValue('mtr-host', input);
  } else if (tool === 'http') {
    setFieldValue('http-url', input);
  } else if (tool === 'ip-lookup') {
    setFieldValue('ipl-host', input);
  }
}

let lastRerunTimestamp = -Infinity;

export function rerunHistory(h) {
  if (state.currentAbortController) {
    showToast('Cancel running probe first (Esc)');
    return;
  }
  const now = performance.now();
  if (now - lastRerunTimestamp < 200) return;
  lastRerunTimestamp = now;

  selectTab(h.tool);
  populateFromHistory(h);
  const form = document.querySelector(`.tool-form[data-tool="${CSS.escape(h.tool)}"]`);
  if (form) form.requestSubmit();
}

export function renderHistory() {
  const historyList = document.querySelector('[data-history-list]');
  if (!historyList) return;

  const arr = loadHistory();
  if (!arr.length) {
    const emptyLi = document.createElement('li');
    emptyLi.className = 'history-empty';
    emptyLi.setAttribute('data-history-empty', '');
    emptyLi.textContent = 'No queries logged in current session.';
    historyList.replaceChildren(emptyLi);
    return;
  }
  historyList.replaceChildren();
  for (const h of arr) {
    const li = document.createElement('li');
    li.dataset.tool = h.tool;
    li.dataset.input = h.input;

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'history-item-btn';
    btn.setAttribute('aria-label', `Re-run ${h.tool} for ${h.input}`);

    const spanTs = document.createElement('span');
    spanTs.className = 'h-ts';
    spanTs.textContent = formatTime(h.ts);

    const spanTool = document.createElement('span');
    spanTool.className = 'h-tool';
    spanTool.textContent = h.tool;

    const spanInput = document.createElement('span');
    spanInput.className = 'h-input';
    spanInput.textContent = h.input;

    const spanResult = document.createElement('span');
    spanResult.className = 'h-result';
    spanResult.dataset.status = h.status === 'ok' ? 'ok' : h.status === 'warn' ? 'warn' : 'err';
    spanResult.textContent = h.result || '';

    btn.append(spanTs, spanTool, spanInput, spanResult);
    btn.addEventListener('click', () => rerunHistory(h));
    li.appendChild(btn);
    historyList.appendChild(li);
  }
}

export function initHistory() {
  const historySection = document.querySelector('.history-section');
  const historyClear = document.querySelector('[data-history-clear]');

  if (historySection) {
    const histCollapseBtn = historySection.querySelector('.collapse-btn');
    const historyList = document.getElementById('history-list');
    const storedHist = safeGetStorage(LS_KEYS.historyCollapsed);
    const isHistCollapsed = storedHist === 'true';
    historySection.dataset.collapsed = String(isHistCollapsed);
    document.documentElement.dataset.historyCollapsed = String(isHistCollapsed);
    if (histCollapseBtn) histCollapseBtn.setAttribute('aria-expanded', String(!isHistCollapsed));
    if (historyList) historyList.inert = isHistCollapsed;

    if (histCollapseBtn) {
      histCollapseBtn.addEventListener('click', () => {
        const isCollapsed =
          document.documentElement.dataset.historyCollapsed === 'true' ||
          historySection.dataset.collapsed === 'true';
        const nextCollapsed = !isCollapsed;
        historySection.dataset.collapsed = String(nextCollapsed);
        document.documentElement.dataset.historyCollapsed = String(nextCollapsed);
        histCollapseBtn.setAttribute('aria-expanded', String(!nextCollapsed));
        if (historyList) historyList.inert = nextCollapsed;
        safeSetStorage(LS_KEYS.historyCollapsed, String(nextCollapsed));
      });
    }
  }

  if (historyClear) {
    historyClear.addEventListener('click', () => {
      memoryHistory = [];
      safeRemoveStorage(LS_KEYS.history);
      renderHistory();
    });
  }

  renderHistory();
}
