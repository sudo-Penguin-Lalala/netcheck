/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { TAB_KEY_MAP } from '../config.js?v=38';
import { selectTab } from '../ui/tabs.js?v=38';
import { state } from './state.js?v=38';

export function initShortcuts() {
  const shortcutsDialog = document.getElementById('shortcuts-dialog');
  const shortcutsBtn = document.getElementById('shortcuts-btn');

  if (shortcutsBtn && shortcutsDialog) {
    shortcutsBtn.addEventListener('click', () => shortcutsDialog.showModal());
  }

  if (shortcutsDialog) {
    shortcutsDialog.addEventListener('click', (e) => {
      if (e.target === shortcutsDialog || e.target.matches('[data-dialog-close]')) {
        shortcutsDialog.close();
      }
    });

  }

  document.addEventListener('keydown', (e) => {
    if (e.isComposing) return;
    if (document.querySelector('dialog[open]')) {
      return;
    }

    const tag = (e.target.tagName || '').toLowerCase();
    const inField = tag === 'input' || tag === 'select' || tag === 'textarea' || e.target.isContentEditable;

    const hasFieldSelection =
      (tag === 'input' || tag === 'textarea') &&
      typeof e.target.selectionStart === 'number' &&
      e.target.selectionStart !== e.target.selectionEnd;
    const hasSelection = hasFieldSelection || Boolean(window.getSelection()?.toString());
    const cannotReadFieldSelection = inField && typeof e.target.selectionStart !== 'number';
    const isCtrlC =
      (e.ctrlKey || e.metaKey) &&
      !e.shiftKey &&
      !e.altKey &&
      e.key.toLowerCase() === 'c' &&
      !hasSelection &&
      !cannotReadFieldSelection;
    if (e.key === 'Escape' || isCtrlC) {
      if (state.currentAbortController) {
        e.preventDefault();
        state.abortCurrentProbe('user_abort');
        return;
      }
    }

    if (e.ctrlKey || e.metaKey || e.altKey) return;

    if (e.key === '?' && !inField) {
      e.preventDefault();
      if (shortcutsDialog) shortcutsDialog.showModal();
      return;
    }

    if (e.key === 'Escape') {
      const activeInputs = document.querySelectorAll('[role="tabpanel"]:not([hidden]) input');
      for (const active of activeInputs) {
        if (document.activeElement === active) {
          active.value = '';
          return;
        }
      }
    }

    const role = e.target.getAttribute ? e.target.getAttribute('role') : null;
    const isInteractive = inField || tag === 'button' || tag === 'a' || tag === 'summary' || role === 'button';
    if (e.key === 'Enter' && !isInteractive) {
      const activeForm = document.querySelector('[role="tabpanel"]:not([hidden]) .tool-form');
      if (activeForm) {
        e.preventDefault();
        activeForm.requestSubmit();
        return;
      }
    }

    if (!inField && TAB_KEY_MAP[e.key.toLowerCase()]) {
      e.preventDefault();
      selectTab(TAB_KEY_MAP[e.key.toLowerCase()], { focus: true });
    }
  });
}
