/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

(function() {
  try {
    var storedTheme = localStorage.getItem('nc.theme.v1');
    if (storedTheme === 'light' || storedTheme === 'dark') {
      document.documentElement.dataset.theme = storedTheme;
    } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
      document.documentElement.dataset.theme = 'light';
    } else {
      document.documentElement.dataset.theme = 'dark';
    }

    var themeColor = document.documentElement.dataset.theme === 'light' ? '#faf8f5' : '#11161e';
    var themeMetas = document.querySelectorAll('meta[name="theme-color"]');
    for (var i = 0; i < themeMetas.length; i++) {
      themeMetas[i].removeAttribute('media');
      themeMetas[i].content = themeColor;
    }

    if (localStorage.getItem('nc.ip_collapsed.v1') === 'false') {
      document.documentElement.dataset.ipCollapsed = 'false';
    } else {
      document.documentElement.dataset.ipCollapsed = 'true';
    }

    if (localStorage.getItem('nc.history_collapsed.v1') === 'true') {
      document.documentElement.dataset.historyCollapsed = 'true';
    } else {
      document.documentElement.dataset.historyCollapsed = 'false';
    }
  } catch (e) {}

  // Initial collapsed sync: HTML ships aria-expanded="true" and focusable
  // content; stored-collapsed cards must get matching aria/inert even
  // before (or without) the app module initializing them.
  function syncCollapsed(cardSelector, btnSelector, bodySelector, collapsed) {
    var card = document.querySelector(cardSelector);
    if (card) card.dataset.collapsed = String(collapsed);
    var btn = document.querySelector(btnSelector);
    if (btn) btn.setAttribute('aria-expanded', String(!collapsed));
    var body = document.querySelector(bodySelector);
    if (body) body.inert = collapsed;
  }
  function syncInitialCollapsed() {
    syncCollapsed('.ip-card', '[data-collapsible-card="ip-card"]', '[data-ip-grid]',
      document.documentElement.dataset.ipCollapsed === 'true');
    syncCollapsed('.history-section', '[data-collapsible-card="history-card"]', '#history-list',
      document.documentElement.dataset.historyCollapsed === 'true');
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', syncInitialCollapsed);
  } else {
    syncInitialCollapsed();
  }
})();
