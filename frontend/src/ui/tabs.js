/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { LS_KEYS, safeGetStorage, safeSetStorage } from '../config.js?v=40';
import { state } from '../core/state.js?v=40';
import { showToast } from './toast.js?v=40';

export function selectTab(tool, { focus = false, focusInput = focus } = {}) {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  if (!tabs.some((t) => t.dataset.tool === tool)) return;
  const panels = [...document.querySelectorAll('[role="tabpanel"]')];

  const current = tabs.find((t) => t.getAttribute('aria-selected') === 'true');
  if (state.currentAbortController && current?.dataset.tool !== tool) {
    state.abortCurrentProbe('tab_switch');
    showToast('Probe cancelled (tab switch)');
  }

  tabs.forEach((t) => {
    const active = t.dataset.tool === tool;
    t.setAttribute('aria-selected', active ? 'true' : 'false');
    t.tabIndex = active ? 0 : -1;
    if (active) {
      if (focus) t.focus();
      const behavior = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
      t.scrollIntoView({ inline: 'center', block: 'nearest', behavior });
    }
  });

  panels.forEach((p) => {
    const active = p.id === `panel-${tool}`;
    p.hidden = !active;
  });

  safeSetStorage(LS_KEYS.tab, tool);

  if (focusInput) {
    const escapedTool = CSS.escape(tool);
    const next = document.querySelector(`#panel-${escapedTool} input, #panel-${escapedTool} select`);
    if (next) next.focus();
  }
}

export function initTabs() {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const tabList = document.querySelector('.tabs');
  const tabsWrap = document.querySelector('.tabs-wrap');

  const updateScrollHints = () => {
    if (!tabList || !tabsWrap) return;
    const moreStart = tabList.scrollLeft > 2;
    const moreEnd = tabList.scrollLeft + tabList.clientWidth < tabList.scrollWidth - 2;
    tabsWrap.classList.toggle('more-start', moreStart);
    tabsWrap.classList.toggle('more-end', moreEnd);
  };

  if (tabList && tabsWrap) {
    tabList.addEventListener('scroll', updateScrollHints, { passive: true });
    window.addEventListener('resize', updateScrollHints, { passive: true });
    requestAnimationFrame(updateScrollHints);
  }

  tabs.forEach((t) => {
    t.addEventListener('click', () => {
      selectTab(t.dataset.tool);
      requestAnimationFrame(updateScrollHints);
    });
    t.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        const dir = e.key === 'ArrowRight' ? 1 : -1;
        const idx = tabs.indexOf(t);
        const next = tabs[(idx + dir + tabs.length) % tabs.length];
        selectTab(next.dataset.tool, { focus: true, focusInput: false });
      } else if (e.key === 'Home') {
        e.preventDefault();
        selectTab(tabs[0].dataset.tool, { focus: true, focusInput: false });
      } else if (e.key === 'End') {
        e.preventDefault();
        selectTab(tabs[tabs.length - 1].dataset.tool, { focus: true, focusInput: false });
      }
    });
  });

  const stored = safeGetStorage(LS_KEYS.tab);
  if (stored && tabs.some((t) => t.dataset.tool === stored)) {
    selectTab(stored);
  }
}
