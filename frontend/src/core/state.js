/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

let _currentAbortController = null;
let _abortReason = '';
let _lastTelemetryPayload = null;
let _lastRawTelemetry = '';
let _lastResultText = '';
let _loadingTimer = null;

export const state = {
  get currentAbortController() {
    return _currentAbortController;
  },
  set currentAbortController(val) {
    _currentAbortController = val;
    if (val) _abortReason = '';
  },
  get abortReason() {
    return _abortReason;
  },

  get lastTelemetryPayload() {
    return _lastTelemetryPayload;
  },
  set lastTelemetryPayload(val) {
    _lastTelemetryPayload = val;
  },

  get lastRawTelemetry() {
    return _lastRawTelemetry;
  },
  set lastRawTelemetry(val) {
    _lastRawTelemetry = val;
  },

  get lastResultText() {
    return _lastResultText;
  },
  set lastResultText(val) {
    _lastResultText = val;
  },

  get loadingTimer() {
    return _loadingTimer;
  },
  set loadingTimer(val) {
    _loadingTimer = val;
  },

  abortCurrentProbe(reason = 'aborted') {
    _abortReason = reason;
    if (_currentAbortController) {
      _currentAbortController.abort();
      _currentAbortController = null;
    }
    if (_loadingTimer) {
      clearInterval(_loadingTimer);
      _loadingTimer = null;
    }
    // Free every Run button, not just aria-busy ones: a probe aborted by
    // tab-switch/cancel must not strand its (or any tool's) button disabled
    // when a different tool's probe later finishes.
    document.querySelectorAll('.run-btn').forEach((b) => {
      b.removeAttribute('aria-busy');
      b.disabled = false;
    });
    const resultSection = document.querySelector('.result-section');
    if (resultSection) {
      resultSection.setAttribute('aria-busy', 'false');
      if (reason === 'tab_switch') {
        resultSection.hidden = true;
      }
    }
  },
};
