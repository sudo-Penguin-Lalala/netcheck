/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { initShortcuts } from './src/core/shortcuts.js?v=38';
import { runners } from './src/runners/index.js?v=38';
import { initAuthDialog } from './src/ui/auth_dialog.js?v=38';
import { initClipboard } from './src/ui/clipboard.js?v=38';
import { buildShareUrl, initForms, syncHostPortFields } from './src/ui/forms.js?v=38';
import { initHistory } from './src/ui/history.js?v=38';
import { initIpCard } from './src/ui/ip_card.js?v=38';
import { initTabs, selectTab } from './src/ui/tabs.js?v=38';
import { initTheme } from './src/ui/theme.js?v=38';
import { hasSecretSeparator, parseHostPort, redactUrl } from './src/formatters/text.js?v=38';

// Share links populate only. Opening a link must never fire a probe or pop
// the token dialog; the user presses Run explicitly.
function initFromQuery() {
  const params = new URLSearchParams(window.location.search);
  const tool = params.get('tool');
  if (!tool || !Object.hasOwn(runners, tool)) {
    // Unknown/missing tool: params may still carry secrets; scrub to bare path.
    if (window.location.search || window.location.hash) {
      history.replaceState(null, '', window.location.pathname);
    }
    return;
  }
  selectTab(tool);
  const form = document.querySelector(`.tool-form[data-tool="${CSS.escape(tool)}"]`);
  if (!form) {
    if (window.location.search || window.location.hash) {
      history.replaceState(null, '', window.location.pathname);
    }
    return;
  }
  for (const [k, v] of params.entries()) {
    if (k === 'tool') continue;
    const field = form.querySelector(`[name="${CSS.escape(k)}"]`);
    if (field) {
      if (field.tagName === 'SELECT') {
        const hasOption = Array.from(field.options).some((opt) => opt.value === v);
        if (hasOption) field.value = v;
      } else if ((k === 'host' || k === 'target') && parseHostPort(v).error) {
        field.value = ''; // secret/invalid host never populates the field
      } else if (k === 'url' && /(?:^|\/\/)[^/?#]*(?:@|%(?:25)*(?:40|3a))/i.test(v)) {
        field.value = redactUrl(v); // userinfo stripped, never populated verbatim
      } else if (k !== 'url' && hasSecretSeparator(v)) {
        field.value = '';
      } else {
        field.value = v;
      }
    }
  }
  syncHostPortFields(form);
  // Keep secret-bearing inbound links (query secrets, user:pass@host,
  // unknown params like token=...) out of the address bar/browser history
  // for every tool: rewrite from form fields only, canonical/redacted.
  const payload = Object.fromEntries(new FormData(form).entries());
  history.replaceState(null, '', buildShareUrl(tool, payload));
  const primaryField = form.querySelector('[name="host"], [name="url"]');
  // Focus only with a fine pointer; on touch it pops the keyboard/scroll-jumps
  // for a link recipient who hasn't chosen to interact yet.
  if (primaryField && window.matchMedia('(pointer: fine)').matches) {
    primaryField.focus({ preventScroll: true });
  }
}

initTheme();
initTabs();
initIpCard();
initHistory();
initAuthDialog();
initShortcuts();
initForms();
initClipboard();
initFromQuery();

window.requestAnimationFrame(() => {
  document.body.classList.remove('preload');
});
