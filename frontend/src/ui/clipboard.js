/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { state } from '../core/state.js?v=40';
import { buildShareUrl } from './forms.js?v=40';
import { rerunHistory } from './history.js?v=40';
import { showToast } from './toast.js?v=40';

function copyText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    return navigator.clipboard.writeText(text);
  }
  const previousFocus = document.activeElement;
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;inset-block-start:0;opacity:0;pointer-events:none';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } finally {
    ta.remove();
    if (previousFocus && typeof previousFocus.focus === 'function') {
      previousFocus.focus({ preventScroll: true });
    }
  }
  return ok ? Promise.resolve() : Promise.reject(new Error('Clipboard unavailable'));
}

function markCopied(t) {
  if (!t.dataset.originalLabel) {
    t.dataset.originalLabel = t.textContent;
  }
  const original = t.dataset.originalLabel;
  t.dataset.copied = 'true';
  t.textContent = '✓ Copied';
  clearTimeout(Number(t.dataset.copyTimer || 0));
  const timer = setTimeout(() => {
    t.textContent = original;
    delete t.dataset.copied;
    delete t.dataset.copyTimer;
  }, 2000);
  t.dataset.copyTimer = String(timer);
}

export function initClipboard() {
  document.addEventListener('click', async (e) => {
    const t = e.target.closest('.copy-btn');
    if (!t) return;

    if (t.matches('[data-rerun-result]')) {
      if (state.lastTelemetryPayload && state.lastTelemetryPayload.tool) {
        rerunHistory(state.lastTelemetryPayload);
        return;
      }
      const form = document.querySelector('[role="tabpanel"]:not([hidden]) .tool-form');
      if (form) {
        form.requestSubmit();
      }
      return;
    }

    if (t.matches('[data-share-result]')) {
      let shareUrl = window.location.href;
      if (state.lastTelemetryPayload && state.lastTelemetryPayload.tool) {
        shareUrl = buildShareUrl(state.lastTelemetryPayload.tool, state.lastTelemetryPayload.payload);
      } else {
        const activeForm = document.querySelector('[role="tabpanel"]:not([hidden]) .tool-form');
        if (activeForm && activeForm.dataset.tool) {
          const payload = Object.fromEntries(new FormData(activeForm).entries());
          for (const key of ['host', 'ip', 'target', 'url']) {
            if (typeof payload[key] === 'string') {
              payload[key] = payload[key].trim();
            }
          }
          shareUrl = buildShareUrl(activeForm.dataset.tool, payload);
        }
      }
      try {
        await copyText(shareUrl);
        showToast('Shareable URL copied to clipboard');
        markCopied(t);
      } catch {
        showToast('Clipboard access denied');
      }
      return;
    }

    let text = '';
    if (t.matches('[data-copy-result]')) {
      text = state.lastRawTelemetry || state.lastResultText;
    } else if (t.dataset.copyTarget) {
      const node = document.querySelector(`[data-field="${t.dataset.copyTarget}"]`);
      text = ((node && node.textContent) || '').trim();
    }
    if (
      !text ||
      text === '—' ||
      text === 'n/a' ||
      text === 'Probing…' ||
      text === 'detecting…' ||
      text === 'unavailable' ||
      text.startsWith('No IPv6 route')
    ) {
      showToast('Nothing to copy yet');
      return;
    }
    try {
      await copyText(text);
      markCopied(t);
    } catch {
      showToast('Clipboard access denied');
    }
  });
}
