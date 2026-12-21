/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { toolLabel } from '../config.js?v=40';
import { state } from '../core/state.js?v=40';
import { formatHostPort, hasSecretSeparator, isValidIp, parseHostPort, redactUrl } from '../formatters/text.js?v=40';
import { runners } from '../runners/index.js?v=40';
import { pushHistory } from './history.js?v=40';
import { showError, showLoading, showResult } from './results.js?v=40';

// Canonicalize ssl/port payload in place: embedded host:port wins over the
// port field. Returns an error message or null.
function canonicalizeHostPort(tool, payload) {
  if ((tool !== 'ssl' && tool !== 'port') || typeof payload.host !== 'string') return null;
  const parsed = parseHostPort(payload.host);
  if (parsed.error) return parsed.error;
  payload.host = parsed.host;
  if (parsed.port !== null) payload.port = String(parsed.port);
  return null;
}

export function syncHostPortFields(form) {
  if (!form || (form.dataset.tool !== 'ssl' && form.dataset.tool !== 'port')) return;
  const hostField = form.querySelector('[name="host"]');
  const portField = form.querySelector('[name="port"]');
  if (!hostField) return;
  const parsed = parseHostPort(hostField.value);
  if (parsed.error) return;
  hostField.value = parsed.host;
  if (portField && parsed.port !== null) portField.value = String(parsed.port);
}

// Copy safe to persist/share: http query secrets redacted, ssl/port canonical.
// Fail closed: an uncanonicalizable host (e.g. user:pass@host) is dropped,
// never persisted or shared verbatim.
function storedPayload(tool, payload) {
  const clone = { ...(payload || {}) };
  if (canonicalizeHostPort(tool, clone)) delete clone.host;
  // Fail closed for every tool, not just ssl/port/http: credentials or
  // query/fragment secrets in any field never persist or share verbatim.
  for (const [k, v] of Object.entries(clone)) {
    if (typeof v !== 'string') continue;
    if (k === 'url') {
      clone[k] = redactUrl(v);
    } else if (k === 'host' || k === 'target') {
      if (tool === 'ssl' || tool === 'port') continue; // canonicalized above
      const parsed = parseHostPort(v);
      if (parsed.error) delete clone[k];
      else clone[k] = parsed.port === null ? parsed.host : formatHostPort(parsed.host, parsed.port);
    } else if (k === 'ip') {
      if (!isValidIp(v)) delete clone[k];
    } else if (k === 'location') {
      if (!['world', 'NA', 'EU', 'AS', 'SA', 'AF', 'OC'].includes(v)) delete clone[k];
    } else if (hasSecretSeparator(v)) {
      delete clone[k];
    }
  }
  return clone;
}

export function buildShareUrl(tool, payload) {
  const safe = storedPayload(tool, payload);
  const params = new URLSearchParams();
  params.set('tool', tool);
  for (const [k, v] of Object.entries(safe)) {
    if (v === null || v === undefined) continue;
    const s = String(v);
    if (s === '') continue;
    params.set(k, s);
  }
  const url = new URL(window.location.href);
  url.search = params.toString();
  url.hash = '';
  return url.toString();
}

export function validateBeforeSend(tool, p, form = null) {
  if (form) form.querySelectorAll('[aria-invalid]').forEach((el) => el.removeAttribute('aria-invalid'));
  const fail = (msg, field = null) => {
    if (form && field) {
      const el = form.querySelector(`[name="${field}"]`);
      if (el) el.setAttribute('aria-invalid', 'true');
    }
    state.lastTelemetryPayload = null;
    showError(toolLabel(tool), { message: msg, code: 'bad_input' });
    return false;
  };

  if (tool === 'headers') return true;
  if (tool === 'rdns') {
    if (!isValidIp(p.ip)) return fail('Enter a valid IPv4 or IPv6 address.', 'ip');
  } else if (tool === 'ping') {
    if (!p.host || !String(p.host).trim()) return fail('Host is required.', 'host');
    const countStr = p.count === undefined || p.count === null ? '' : String(p.count).trim();
    const count = Number(countStr);
    if (!countStr || !Number.isInteger(count) || count < 1 || count > 10) {
      return fail('Count must be an integer between 1 and 10.', 'count');
    }
  } else if (tool === 'traceroute') {
    if (!p.host || !String(p.host).trim()) return fail('Host is required.', 'host');
    const hopsStr = p.max_hops === undefined || p.max_hops === null ? '' : String(p.max_hops).trim();
    const maxHops = Number(hopsStr);
    if (!hopsStr || !Number.isInteger(maxHops) || maxHops < 1 || maxHops > 64) {
      return fail('Max hops must be an integer between 1 and 64.', 'max_hops');
    }
  } else if (tool === 'port') {
    if (!p.host || !p.host.trim()) return fail('Host is required.', 'host');
    const portStr = p.port === undefined || p.port === null ? '' : String(p.port).trim();
    const port = Number(portStr);
    if (!portStr || !Number.isInteger(port) || port < 1 || port > 65535) return fail('Port must be 1–65535.', 'port');
    if (p.timeout !== undefined && String(p.timeout).trim() !== '') {
      const timeout = Number(p.timeout);
      if (!Number.isFinite(timeout) || timeout < 0.1 || timeout > 10) {
        return fail('Timeout must be 0.1–10s.', 'timeout');
      }
    }
  } else if (tool === 'ssl') {
    if (!p.host || !p.host.trim()) return fail('Host is required.', 'host');
    if (p.port !== undefined && p.port !== '') {
      const port = Number(p.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) return fail('Port must be 1–65535.', 'port');
    }
  } else if (tool === 'http') {
    if (!p.url || !String(p.url).trim()) return fail('URL is required.', 'url');
    try {
      const raw = String(p.url).trim();
      const u = new URL(raw.includes('://') ? raw : `https://${raw}`);
      if (u.username || u.password) return fail('URLs with embedded credentials are not supported.', 'url');
    } catch {
      return fail('Enter a valid URL.', 'url');
    }
  } else if (tool === 'mtr') {
    if (!p.host || !String(p.host).trim()) return fail('Host is required.', 'host');
  } else if (tool === 'ip-lookup') {
    if (!p.ip || !String(p.ip).trim()) return fail('IP address is required.', 'ip');
    if (!isValidIp(p.ip)) return fail('Enter a valid IPv4 or IPv6 address.', 'ip');
  } else {
    const key = tool === 'whois' ? 'target' : 'host';
    if (!p[key] || !String(p[key]).trim()) return fail(`${tool === 'whois' ? 'Domain' : 'Host'} is required.`, key);
  }
  return true;
}

export function summarizeInput(tool, rawPayload) {
  const p = storedPayload(tool, rawPayload);
  const loc = p.location && p.location !== 'world' ? ` (${p.location})` : '';
  if (tool === 'dns') return `${p.host || '(redacted)'} ${p.type || ''}`.trim();
  if (tool === 'ping') return `${p.host || '(redacted)'} ×${p.count || 4}${loc}`;
  if (tool === 'traceroute') {
    const hops = Number(p.max_hops) && Number(p.max_hops) !== 30 ? ` / ${p.max_hops}h` : '';
    return `${p.host || '(redacted)'}${hops}${loc}`;
  }
  if (tool === 'mtr') return `${p.host || '(redacted)'}${loc}`;
  if (tool === 'port') return p.host ? `${formatHostPort(p.host, p.port || 443)}${loc}` : `(redacted)${loc}`;
  if (tool === 'rdns') return p.ip || '(redacted)';
  if (tool === 'whois') return p.target || '(redacted)';
  if (tool === 'ssl') return p.host ? `${formatHostPort(p.host, p.port || 443)}${loc}` : `(redacted)${loc}`;
  if (tool === 'headers') return 'browser headers';
  if (tool === 'http') return `${redactUrl(p.url || '') || '(redacted)'}${loc}`;
  if (tool === 'ip-lookup') return p.ip || '(redacted)';
  return '';
}

const lastSubmitTimestamps = new WeakMap();
let runningProbe = null; // { btn, controller } owning the disabled Run button

function isUserCancel() {
  return (
    state.currentAbortController === null &&
    (state.abortReason === 'user_abort' || state.abortReason === 'user_click')
  );
}

function handleUserCancel(tool, payload) {
  showError(toolLabel(tool), { code: 'cancelled', message: 'Probe cancelled by operator.' });
  pushHistory({
    tool,
    input: summarizeInput(tool, payload),
    payload: storedPayload(tool, payload),
    result: 'cancelled',
    status: 'warn',
    ts: Date.now(),
  });
}

export function initForms() {
  document.querySelectorAll('.tool-form').forEach((form) => {
    form.addEventListener('input', (e) => e.target.removeAttribute?.('aria-invalid'));
    if (form.dataset.tool === 'ssl' || form.dataset.tool === 'port') {
      const hostField = form.querySelector('[name="host"]');
      const portField = form.querySelector('[name="port"]');
      if (hostField) {
        // Typing/pasting host:port syncs Port live; host canonicalizes on blur.
        hostField.addEventListener('input', () => {
          const parsed = parseHostPort(hostField.value);
          if (!parsed.error && parsed.port !== null && portField) portField.value = String(parsed.port);
        });
        hostField.addEventListener('blur', () => syncHostPortFields(form));
      }
    }
    form.addEventListener('submit', async (e) => {
      e.preventDefault();

      // One probe at a time: a resubmit would abort the running probe
      // client-side but still burn a fresh upstream measurement.
      // Cancel (button/Esc) or switching tab frees the slot.
      if (state.currentAbortController) return;

      const now = performance.now();
      if (now - (lastSubmitTimestamps.get(form) ?? -Infinity) < 120) {
        return;
      }
      lastSubmitTimestamps.set(form, now);

      const tool = form.dataset.tool;
      const fd = new FormData(form);
      const payload = Object.fromEntries(fd.entries());
      for (const key of ['host', 'ip', 'target', 'url']) {
        if (typeof payload[key] === 'string') {
          payload[key] = payload[key].trim();
        }
      }

      // Canonicalize + validate BEFORE aborting: an invalid submit must
      // not kill a running probe or clobber its telemetry state.
      const canonError = canonicalizeHostPort(tool, payload);
      if (canonError) {
        const hostEl = form.querySelector('[name="host"]');
        if (hostEl) hostEl.setAttribute('aria-invalid', 'true');
        state.lastTelemetryPayload = null;
        showError(toolLabel(tool), { message: canonError, code: 'bad_input' });
        return;
      }
      if (tool === 'ssl' || tool === 'port') {
        const hostField = form.querySelector('[name="host"]');
        const portField = form.querySelector('[name="port"]');
        if (hostField) hostField.value = payload.host;
        if (portField && payload.port !== undefined) portField.value = payload.port;
      }

      if (!validateBeforeSend(tool, payload, form)) return;

      state.abortCurrentProbe('new_submit');

      const controller = new AbortController();
      state.currentAbortController = controller;
      state.lastTelemetryPayload = { tool, payload };

      const btn = form.querySelector('.run-btn');
      runningProbe = { btn, controller };
      if (btn) {
        btn.setAttribute('aria-busy', 'true');
        btn.disabled = true;
      }
      showLoading(toolLabel(tool));

      try {
        const runner = runners[tool];
        if (!runner) throw new Error(`No runner found for tool: ${tool}`);
        const { html: htmlOut, summary, rawText } = await runner(payload);
        if (state.currentAbortController !== controller || controller.signal.aborted) {
          if (controller.signal.aborted && isUserCancel()) {
            handleUserCancel(tool, payload);
          }
          return;
        }
        state.lastRawTelemetry = rawText || '';
        showResult(toolLabel(tool), htmlOut);

        history.replaceState(null, '', buildShareUrl(tool, payload));
        pushHistory({
          tool,
          input: summarizeInput(tool, payload),
          payload: storedPayload(tool, payload),
          result: summary,
          status: 'ok',
          ts: Date.now(),
        });
      } catch (err) {
        const userCancelled = isUserCancel();
        if (state.currentAbortController !== controller && !userCancelled) {
          return;
        }
        if (controller.signal.aborted || err.code === 'cancelled' || err.name === 'AbortError') {
          handleUserCancel(tool, payload);
          return;
        }
        showError(toolLabel(tool), err);
        pushHistory({
          tool,
          input: summarizeInput(tool, payload),
          payload: storedPayload(tool, payload),
          result: err.message || 'error',
          status: 'err',
          ts: Date.now(),
        });
      } finally {
        // Always re-enable own button unless a newer probe on the SAME
        // form now owns it (same button element). A newer probe on a
        // different tool must not strand this button disabled.
        const newerSameButton =
          runningProbe && runningProbe.btn === btn && runningProbe.controller !== controller;
        if (!newerSameButton && btn) {
          btn.removeAttribute('aria-busy');
          btn.disabled = false;
        }
        if (runningProbe && runningProbe.controller === controller) {
          runningProbe = null;
        }
        if (state.currentAbortController === controller) {
          state.currentAbortController = null;
        }
      }
    });
  });
}
