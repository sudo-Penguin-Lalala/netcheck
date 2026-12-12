/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { state } from '../core/state.js?v=38';
import { openTokenDialog } from './auth_dialog.js?v=38';

const resultSection = document.querySelector('.result-section');
const resultTitle = document.querySelector('[data-result-title]');
const resultBody = document.querySelector('[data-result-body]');

function clearLoadingTimer() {
  if (state.loadingTimer) {
    clearInterval(state.loadingTimer);
    state.loadingTimer = null;
  }
}

function scrollResultIntoView() {
  if (!resultSection) return;
  const behavior = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
  resultSection.scrollIntoView({ behavior, block: 'nearest' });
}

// Allowlist sanitizer: runner HTML needs only these tags (verified by grep
// over src/runners). Everything else is unwrapped (children kept) or, for
// active/embedding content, dropped with its subtree. No URL attributes
// survive, so no external loads, beacons, or open redirects from results.
const ALLOWED_TAGS = new Set([
  'P', 'SPAN', 'STRONG', 'CODE', 'PRE', 'TABLE', 'THEAD', 'TBODY', 'TR',
  'TH', 'TD', 'UL', 'LI', 'DIV', 'BR', 'DETAILS', 'SUMMARY',
]);
const DROP_TAGS = new Set([
  'SCRIPT', 'STYLE', 'IFRAME', 'OBJECT', 'EMBED', 'FRAME', 'FRAMESET',
  'BASE', 'META', 'LINK', 'SVG', 'MATH', 'TEMPLATE', 'FORM', 'NOSCRIPT',
  'IMG', 'VIDEO', 'AUDIO', 'SOURCE', 'TRACK', 'INPUT', 'BUTTON', 'SELECT',
  'TEXTAREA', 'CANVAS', 'MAP', 'AREA',
]);
const ALLOWED_ATTRS = new Set(['class', 'title', 'aria-label', 'scope', 'data-latency-band']);

function sanitizeResultTree(root) {
  for (const node of Array.from(root.childNodes)) {
    if (node.nodeType === Node.TEXT_NODE) continue;
    if (node.nodeType !== Node.ELEMENT_NODE) {
      node.remove();
      continue;
    }
    if (DROP_TAGS.has(node.tagName)) {
      node.remove();
      continue;
    }
    sanitizeResultTree(node);
    if (!ALLOWED_TAGS.has(node.tagName)) {
      node.replaceWith(...node.childNodes);
      continue;
    }
    for (const attr of Array.from(node.attributes)) {
      const name = attr.name.toLowerCase();
      if (
        !ALLOWED_ATTRS.has(name) ||
        (name === 'scope' && !['col', 'row', 'colgroup', 'rowgroup'].includes(attr.value)) ||
        (name === 'data-latency-band' && !['low', 'mid', 'high'].includes(attr.value))
      ) {
        node.removeAttribute(attr.name);
      }
    }
  }
}

export function showResult(title, htmlContent) {
  clearLoadingTimer();
  if (!resultSection || !resultTitle || !resultBody) return;

  resultSection.hidden = false;
  resultTitle.textContent = `> ${title}`;
  resultBody.replaceChildren();
  if (typeof htmlContent === 'string') {
    const parser = new DOMParser();
    const doc = parser.parseFromString(htmlContent, 'text/html');
    sanitizeResultTree(doc.body);
    resultBody.replaceChildren(...doc.body.childNodes);
  } else if (htmlContent instanceof Node) {
    resultBody.appendChild(htmlContent);
  }
  resultSection.setAttribute('aria-busy', 'false');
  state.lastResultText = resultBody.innerText;
  scrollResultIntoView();
}

export function showLoading(title) {
  clearLoadingTimer();
  if (!resultSection || !resultTitle || !resultBody) return;

  resultSection.hidden = false;
  resultTitle.textContent = `> ${title}`;
  resultBody.replaceChildren();

  const p = document.createElement('p');
  p.className = 'loading';
  const sp = document.createElement('span');
  sp.className = 'spinner';
  sp.setAttribute('aria-hidden', 'true');
  const lbl = document.createElement('span');
  lbl.className = 'label';
  lbl.textContent = 'Executing telemetry probe…';
  const el = document.createElement('span');
  el.className = 'dim';
  el.setAttribute('data-elapsed', '');
  el.setAttribute('aria-hidden', 'true');
  el.textContent = '0.0s';

  const cancelBtn = document.createElement('button');
  cancelBtn.type = 'button';
  cancelBtn.className = 'cancel-probe-btn';
  cancelBtn.textContent = 'Cancel (Esc)';
  cancelBtn.setAttribute('aria-label', 'Cancel running probe');
  cancelBtn.addEventListener('click', () => {
    const hadController = Boolean(state.currentAbortController);
    state.abortCurrentProbe('user_click');
    if (!hadController) {
      showError(title, { code: 'cancelled', message: 'Probe cancelled by operator.' });
    }
  });

  p.append(sp, lbl, el, cancelBtn);
  resultBody.appendChild(p);
  resultSection.setAttribute('aria-busy', 'true');
  state.lastResultText = '';
  state.lastRawTelemetry = '';

  const start = performance.now();
  state.loadingTimer = setInterval(() => {
    if (!el.isConnected) {
      clearLoadingTimer();
      return;
    }
    el.textContent = `${((performance.now() - start) / 1000).toFixed(1)}s`;
  }, 100);
}

export function showError(title, err) {
  clearLoadingTimer();
  if (!resultSection || !resultTitle || !resultBody) return;

  resultSection.hidden = false;
  resultTitle.textContent = `> ${title} (error)`;

  const isAuthError = err.status === 401 || err.code === 'unauthorized';
  if (isAuthError) {
    const card = document.createElement('div');
    card.className = 'error-card';

    const titleP = document.createElement('p');
    titleP.className = 'err-title';
    const strong = document.createElement('strong');
    strong.textContent = err.code || 'unauthorized';
    titleP.append(strong, document.createTextNode(`: ${err.message || 'Authentication required'}`));

    const hintP = document.createElement('p');
    hintP.className = 'err-hint';
    const codeEl = document.createElement('code');
    codeEl.textContent = 'AUTH_TOKEN';
    hintP.append(
      document.createTextNode('This instance is configured with '),
      codeEl,
      document.createTextNode('. Provide a valid Bearer token to execute remote probes.')
    );

    const promptBtn = document.createElement('button');
    promptBtn.type = 'button';
    promptBtn.className = 'retry-btn';
    promptBtn.setAttribute('data-auth-prompt', '');
    promptBtn.textContent = 'Enter Auth Token';
    promptBtn.addEventListener('click', () => {
      openTokenDialog();
    });

    card.append(titleP, hintP, promptBtn);
    resultBody.replaceChildren(card);
  } else {
    const p = document.createElement('p');
    p.className = 'err';
    const msgWrap = document.createElement('span');
    const strong = document.createElement('strong');
    strong.textContent = err.code || 'error';
    msgWrap.append(strong, document.createTextNode(`: ${err.message || 'Probe execution failed.'}`));
    p.append(msgWrap);
    resultBody.replaceChildren(p);
  }

  resultSection.setAttribute('aria-busy', 'false');
  state.lastResultText = `ERROR: ${err.code || 'error'}: ${err.message || 'Probe execution failed.'}`;
  state.lastRawTelemetry = state.lastResultText;
  scrollResultIntoView();
}
