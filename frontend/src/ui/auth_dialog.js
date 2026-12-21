/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { LS_KEYS, safeGetStorage, safeRemoveStorage, safeSetStorage } from '../config.js?v=40';
import { loadIp, retryLoadIpAfterAuth } from './ip_card.js?v=40';
import { showToast } from './toast.js?v=40';

let serverAuthState = 'unknown'; // 'unknown' | 'public' | 'required'
let tokenRejected = false;
let authCheckPromise = null;

export function updateVisualViewport() {
  if (typeof window === 'undefined' || !window.visualViewport) return;
  const vv = window.visualViewport;
  document.documentElement.style.setProperty('--visual-viewport-height', `${vv.height}px`);
  document.documentElement.style.setProperty('--visual-viewport-offset-top', `${vv.offsetTop}px`);
}

if (typeof window !== 'undefined' && window.visualViewport) {
  window.visualViewport.addEventListener('resize', updateVisualViewport);
  window.visualViewport.addEventListener('scroll', updateVisualViewport);
  updateVisualViewport();
}

export function updateAuthStatusUI() {
  const tokenBtn = document.getElementById('token-btn');
  const tokenServerStatus = document.getElementById('token-server-status');
  const token = (safeGetStorage(LS_KEYS.token) || '').trim();

  if (tokenBtn) {
    if (token && tokenRejected) {
      tokenBtn.dataset.authState = 'invalid';
      tokenBtn.setAttribute('title', 'Auth Token Invalid (HTTP 401)');
      tokenBtn.setAttribute('aria-label', 'Auth Token Invalid');
    } else if (token) {
      tokenBtn.dataset.authState = 'active';
      tokenBtn.setAttribute('title', 'Auth Token (Configured)');
      tokenBtn.setAttribute('aria-label', 'Auth Token (Configured)');
    } else if (serverAuthState === 'required') {
      tokenBtn.dataset.authState = 'required';
      tokenBtn.setAttribute('title', 'Auth Token Required');
      tokenBtn.setAttribute('aria-label', 'Auth Token Required');
    } else if (serverAuthState === 'unknown') {
      tokenBtn.dataset.authState = 'unknown';
      tokenBtn.setAttribute('title', 'Auth Token (Policy Unverified)');
      tokenBtn.setAttribute('aria-label', 'Auth Token (Policy Unverified)');
    } else {
      delete tokenBtn.dataset.authState;
      tokenBtn.setAttribute('title', 'Configure Auth Token (Optional)');
      tokenBtn.setAttribute('aria-label', 'Configure Auth Token (Optional)');
    }
  }

  if (tokenServerStatus) {
    if (serverAuthState === 'required') {
      if (token && tokenRejected) {
        tokenServerStatus.innerHTML =
          `<p><strong>Endpoint Security Policy:</strong> Bearer authentication <span class="warn">required</span></p>` +
          `<p><strong>Local Authorization:</strong> <span class="err">Token rejected (HTTP 401)</span>: update or clear your Bearer token</p>`;
      } else if (token) {
        tokenServerStatus.innerHTML =
          `<p><strong>Endpoint Security Policy:</strong> Bearer authentication <span class="ok">enforced</span></p>` +
          `<p><strong>Local Authorization:</strong> Bearer token <span class="ok">active</span> (telemetry authorized)</p>`;
      } else {
        tokenServerStatus.innerHTML =
          `<p><strong>Endpoint Security Policy:</strong> Bearer authentication <span class="warn">required</span></p>` +
          `<p><strong>Local Authorization:</strong> <span class="err">No token provided</span>: API queries require a valid Bearer token</p>`;
      }
    } else if (serverAuthState === 'unknown') {
      if (token && tokenRejected) {
        tokenServerStatus.innerHTML =
          `<p><strong>Endpoint Security Policy:</strong> <span class="warn">Unable to verify endpoint auth policy (fail-closed)</span></p>` +
          `<p><strong>Local Authorization:</strong> <span class="err">Token rejected (HTTP 401)</span>: update or clear your Bearer token</p>`;
      } else if (token) {
        tokenServerStatus.innerHTML =
          `<p><strong>Endpoint Security Policy:</strong> <span class="warn">Unable to verify endpoint auth policy (fail-closed)</span></p>` +
          `<p><strong>Local Authorization:</strong> Bearer token <span class="ok">active</span> (forwarded in Authorization header)</p>`;
      } else {
        tokenServerStatus.innerHTML =
          `<p><strong>Endpoint Security Policy:</strong> <span class="warn">Unable to verify endpoint auth policy (fail-closed)</span></p>` +
          `<p><strong>Local Authorization:</strong> <span class="err">No token provided</span>: endpoint may require a Bearer token</p>`;
      }
    } else {
      if (token) {
        tokenServerStatus.innerHTML =
          `<p><strong>Endpoint Security Policy:</strong> <span class="ok">Public Access</span> (AUTH_TOKEN not enforced)</p>` +
          `<p><strong>Local Authorization:</strong> Bearer token saved (forwarded in Authorization header)</p>`;
      } else {
        tokenServerStatus.innerHTML =
          `<p><strong>Endpoint Security Policy:</strong> <span class="ok">Public Access</span> (No authentication required)</p>` +
          `<p>Diagnostics endpoints open to anonymous queries. Token configuration is optional.</p>`;
      }
    }
  }
}

export function checkServerAuth() {
  if (authCheckPromise) return authCheckPromise;
  authCheckPromise = (async () => {
    try {
      const signal =
        typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
          ? AbortSignal.timeout(5000)
          : undefined;
      const res = await fetch('/api/healthz', signal ? { signal } : undefined);
      if (res.ok) {
        const data = await res.json();
        serverAuthState = data && data.auth_required ? 'required' : 'public';
        updateAuthStatusUI();
        // Policy resolved after a transient failure may have stranded
        // the IP card in fail-closed "Auth required": let it retry.
        retryLoadIpAfterAuth(serverAuthState);
        return serverAuthState === 'required';
      }
    } catch {}
    authCheckPromise = null;
    serverAuthState = 'unknown';
    updateAuthStatusUI();
    return true;
  })();
  return authCheckPromise;
}

export function openTokenDialog() {
  updateVisualViewport();
  const tokenDialog = document.getElementById('token-dialog');
  const tokenInput = document.getElementById('token-input');
  if (!tokenDialog) return;
  if (tokenInput) tokenInput.value = safeGetStorage(LS_KEYS.token) || '';
  if (serverAuthState === 'unknown') checkServerAuth();
  updateAuthStatusUI();
  if (!tokenDialog.open) tokenDialog.showModal();
  if (tokenInput && window.matchMedia && window.matchMedia('(pointer: fine)').matches) {
    tokenInput.focus();
  }
}

export function initAuthDialog() {
  const tokenDialog = document.getElementById('token-dialog');
  const tokenBtn = document.getElementById('token-btn');
  const tokenForm = document.getElementById('token-form');
  const tokenInput = document.getElementById('token-input');
  const tokenClearBtn = document.getElementById('token-clear-btn');

  if (tokenBtn) tokenBtn.addEventListener('click', openTokenDialog);

  if (tokenDialog) {
    tokenDialog.addEventListener('click', (e) => {
      if (e.target === tokenDialog || e.target.matches('[data-token-close]')) {
        tokenDialog.close();
      }
    });
  }

  if (tokenForm) {
    tokenForm.addEventListener('submit', (e) => {
      e.preventDefault();
      tokenRejected = false;
      const val = (tokenInput ? tokenInput.value : '').trim();
      if (val) {
        if (safeSetStorage(LS_KEYS.token, val)) {
          showToast('Auth token saved');
        } else {
          showToast('Failed to save auth token');
        }
      } else {
        safeRemoveStorage(LS_KEYS.token);
        showToast('Auth token cleared');
      }
      updateAuthStatusUI();
      if (tokenDialog) tokenDialog.close();
      loadIp();
    });
  }

  if (tokenClearBtn) {
    tokenClearBtn.addEventListener('click', () => {
      tokenRejected = false;
      safeRemoveStorage(LS_KEYS.token);
      if (tokenInput) tokenInput.value = '';
      showToast('Auth token cleared');
      updateAuthStatusUI();
      if (tokenDialog) tokenDialog.close();
      loadIp();
    });
  }

  document.addEventListener('netcheck:auth-status', (e) => {
    const next = Boolean(e.detail && e.detail.rejected);
    if (tokenRejected !== next) {
      tokenRejected = next;
      updateAuthStatusUI();
    }
  });

  updateAuthStatusUI();
  checkServerAuth();
  // Share links populate only: ?dialog=token / #token never pops the dialog.
}
