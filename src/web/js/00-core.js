(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const app = $('#app');
  const modal = $('#modal');
  const toast = $('#toast');

  const S = {
    me: null, features: {}, runtime: {}, permissions: {}, csrf: '', route: { path: [], query: {} },
    cache: {}, language: 'en', catalog: { messages: {}, patterns: [] }, loading: 0,
  };
  const LANGUAGES = { en: 'English', pl: 'Polski' };
  const ASSET_ID = document.querySelector('meta[name="pa-rs-asset"]')?.content || '';

  // ---------------------------------------------------------------- helpers
  const icon = name => `<svg class="icon" aria-hidden="true"><use href="assets/icons.${ASSET_ID}.svg#icon-${name}"></use></svg>`;
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);
  const enc = encodeURIComponent;

  /** Translate an English UI string; `{name}` placeholders are filled from vars. */
  function t(text, vars) {
    const source = String(text ?? '');
    let out = S.catalog.messages?.[source];
    if (out == null) {
      out = source;
      for (const pattern of S.catalog.patterns || []) {
        try {
          const regex = new RegExp(pattern.match, pattern.flags || '');
          if (regex.test(source)) { out = source.replace(regex, pattern.replace); break; }
        } catch { /* ignore broken pattern */ }
      }
    }
    if (vars) out = out.replace(/\{(\w+)\}/g, (m, key) => (key in vars ? String(vars[key]) : m));
    return out;
  }
  const te = (text, vars) => esc(t(text, vars));

  function h(tag, attrs = {}, ...children) {
    const element = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (key === 'class') element.className = value;
      else if (key.startsWith('on')) element.addEventListener(key.slice(2), value);
      else if (value != null && value !== false) element.setAttribute(key, value === true ? '' : value);
    }
    for (const child of children.flat()) {
      if (child == null) continue;
      element.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return element;
  }

  // ---------------------------------------------------------------- i18n
  async function loadLanguage(language) {
    const normalized = String(language || 'en').toLowerCase().split('-')[0];
    const selected = LANGUAGES[normalized] ? normalized : 'en';
    S.catalog = { messages: {}, patterns: [] };
    if (selected !== 'en') {
      try {
        const response = await fetch(`assets/i18n/${selected}.json?v=${ASSET_ID}`, { cache: 'no-cache' });
        if (!response.ok) throw new Error(`language ${selected}: ${response.status}`);
        const catalog = await response.json();
        S.catalog = { messages: catalog.messages || {}, patterns: catalog.patterns || [] };
      } catch (error) {
        console.warn('i18n catalog load failed', error);
      }
    }
    S.language = selected;
    document.documentElement.lang = selected;
    try { localStorage.setItem('pa_language', selected); } catch { /* storage unavailable */ }
  }

  async function initLanguage() {
    let stored = '';
    try { stored = localStorage.getItem('pa_language') || ''; } catch { /* ignore */ }
    const browser = (navigator.language || '').toLowerCase().startsWith('pl') ? 'pl' : '';
    await loadLanguage(stored || document.documentElement.lang || browser || 'en');
  }

  async function setLanguage(language) {
    if (!LANGUAGES[language] || language === S.language) return;
    await loadLanguage(language);
    if (S.me) { shell(); render(); } else loginView();
  }

  const languageOptions = () => Object.entries(LANGUAGES)
    .map(([value, label]) => `<option value="${value}" ${value === S.language ? 'selected' : ''}>${label}</option>`)
    .join('');

  // ---------------------------------------------------------------- feedback
  function showToast(message, error = false) {
    toast.textContent = t(message);
    toast.classList.toggle('error', error);
    toast.hidden = false;
    clearTimeout(showToast.timer);
    showToast.timer = setTimeout(() => { toast.hidden = true; }, error ? 6000 : 3500);
  }

  function setLoading(delta) {
    S.loading = Math.max(0, S.loading + delta);
    const bar = $('#routeProgress');
    if (bar) bar.hidden = S.loading === 0;
    document.body.classList.toggle('api-busy', S.loading > 0);
  }

  // ---------------------------------------------------------------- API
  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    let body = options.body;
    if (body != null && typeof body !== 'string' && !(body instanceof FormData)) body = JSON.stringify(body);
    if (body != null && !(body instanceof FormData)) headers.set('content-type', 'application/json');
    const method = options.method || 'GET';
    if (method !== 'GET' && S.csrf) headers.set('x-csrf-token', S.csrf);
    setLoading(1);
    try {
      const response = await fetch(`api${path}`, { credentials: 'same-origin', method, headers, body });
      if (response.status === 204) return null;
      let data = null;
      try { data = await response.json(); } catch { /* empty body */ }
      if (!response.ok) {
        const error = new Error(data?.error?.message || `${response.status} ${response.statusText}`);
        error.code = data?.error?.code;
        error.status = response.status;
        if (response.status === 401 && S.me && !path.startsWith('/auth/')) {
          S.me = null;
          S.csrf = '';
          loginView(t('Your session has ended. Please sign in again.'));
        }
        throw error;
      }
      return data;
    } finally {
      setLoading(-1);
    }
  }
  api.get = path => api(path);
  api.post = (path, body) => api(path, { method: 'POST', body: body ?? {} });
  api.put = (path, body) => api(path, { method: 'PUT', body: body ?? {} });
  api.del = (path, body) => api(path, { method: 'DELETE', body });

  // ---------------------------------------------------------------- routing
  function parseHash() {
    const raw = (location.hash || '').replace(/^#\/?/, '');
    const [pathPart, queryPart = ''] = raw.split('?');
    const path = pathPart.split('/').filter(Boolean).map(decodeURIComponent);
    const query = Object.fromEntries(new URLSearchParams(queryPart));
    return { path, query };
  }

  function href(path, query) {
    const segments = (Array.isArray(path) ? path : [path]).filter(item => item != null && item !== '').map(item => enc(item));
    const qs = query ? new URLSearchParams(Object.entries(query).filter(([, v]) => v != null && v !== '')).toString() : '';
    return `#/${segments.join('/')}${qs ? `?${qs}` : ''}`;
  }

  function navigate(path, query, replace = false) {
    const target = href(path, query);
    if (target === location.hash) { render(); return; }
    if (replace) { history.replaceState(null, '', target); render(); } else location.hash = target;
  }

  const ROUTES = [];
  /** Page renderers of the register look, by route name; classic is the fallback. */
  const REGISTER = {};
  const isRegister = () => document.documentElement.dataset.look !== 'classic';
  function setLook(look) {
    document.documentElement.dataset.look = look;
    try { localStorage.setItem('pa_look', look); } catch { /* storage unavailable */ }
    if (S.me) { shell(); render(); } else loginView();
  }
  function setRoutes(list) { ROUTES.splice(0, ROUTES.length, ...list); }

  async function render() {
    if (!S.me) return;
    S.route = parseHash();
    const name = S.route.path[0] || 'overview';
    const def = ROUTES.find(item => item.name === name && item.visible());
    const content = $('#content');
    if (!content) return;
    const view = (isRegister() && REGISTER[name]) || null;
    $$('#nav [data-route]').forEach(link => link.classList.toggle('active', link.dataset.route === (view?.nav || def?.nav || name)));
    document.body.classList.toggle('has-index', Boolean(view?.index));
    document.body.classList.remove('nav-open');
    if (!def) {
      navigate('overview', null, true);
      return;
    }
    content.innerHTML = `<div class="empty">${te('Loading…')}</div>`;
    const token = (render.token = (render.token || 0) + 1);
    try {
      await (view?.render || def.render)(S.route.path.slice(1), S.route.query, content);
      if (token === render.token) content.focus({ preventScroll: true });
    } catch (error) {
      if (token !== render.token || error.status === 401) return;
      content.innerHTML = `<div class="panel"><div class="empty">${esc(t(error.message))}</div></div>`;
    }
  }

  // ---------------------------------------------------------------- layout
  function roleLabel() {
    if (S.me.role === 'global_admin') return t('Global administrator');
    if (S.me.role === 'admin') return t('Domain administrator');
    return t('Mailbox user');
  }

  function shell() {
    const searchBox = S.me.kind === 'admin'
      ? `<form class="search" id="globalSearchForm" role="search"><span>${icon('search')}</span><input id="globalSearch" type="search" placeholder="${te('Search mailboxes and aliases…')}" value="${esc(S.route.query?.q || '')}"></form>`
      : '<div></div>';
    app.innerHTML = `<div class="shell">
      <header class="topbar">
        <div id="routeProgress" class="route-progress" hidden><span></span></div>
        <div class="brand"><button class="btn ghost nav-toggle" id="navToggle" aria-label="${te('Menu')}">${icon('menu')}</button>${icon('mail')}<span>PostfixAdmin-RS</span></div>
        ${searchBox}
        <div class="top-actions">
          ${S.runtime?.database_read_only ? `<span class="badge off" title="${te('Database connection is read-only')}">READ ONLY</span>` : ''}
          <button class="btn ghost look-toggle" id="lookBtn">${te(isRegister() ? 'Classic view' : 'New view')}</button>
          <select id="languageSelect" class="compact-select language-select" aria-label="${te('Language')}">${languageOptions()}</select>
          <button class="btn theme-toggle" id="themeBtn"></button>
          <div class="who"><strong>${esc(S.me.username)}</strong><span>${esc(roleLabel())}</span></div>
          <button class="btn ghost" id="logoutBtn" title="${te('Sign out')}" aria-label="${te('Sign out')}">${icon('log-out')}</button>
        </div>
      </header>
      ${isRegister() ? '<nav class="nav mainnav" id="nav"></nav>' : ''}
      <div class="body">
        <aside class="sidebar">${isRegister() ? '<div id="index"></div>' : '<nav class="nav" id="nav"></nav>'}</aside>
        <main class="content" id="content" tabindex="-1"></main>
      </div>
    </div>`;
    $('#logoutBtn').onclick = logout;
    $('#lookBtn').onclick = () => setLook(isRegister() ? 'classic' : 'register');
    $('#navToggle').onclick = () => document.body.classList.toggle('nav-open');
    $('#languageSelect').onchange = event => setLanguage(event.target.value);
    const updateTheme = () => {
      const light = document.documentElement.dataset.theme === 'light';
      const label = t(light ? 'Switch to dark theme' : 'Switch to light theme');
      const button = $('#themeBtn');
      button.innerHTML = icon(light ? 'moon' : 'sun');
      button.title = label;
      button.setAttribute('aria-label', label);
    };
    updateTheme();
    $('#themeBtn').onclick = () => {
      const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem('pa_theme', next); } catch { /* ignore */ }
      updateTheme();
    };
    const searchForm = $('#globalSearchForm');
    if (searchForm) searchForm.onsubmit = event => {
      event.preventDefault();
      const q = $('#globalSearch').value.trim();
      if (q) navigate('search', { q });
    };
    renderNav();
  }

  function renderNav() {
    const nav = $('#nav');
    let group = '';
    for (const def of ROUTES) {
      if (!def.label || !def.visible() || (isRegister() && REGISTER[def.name]?.hidden?.())) continue;
      if (def.group !== group) {
        nav.insertAdjacentHTML('beforeend', `<div class="nav-section">${te(def.group)}</div>`);
        group = def.group;
      }
      nav.insertAdjacentHTML('beforeend', `<a href="${def.href ? def.href() : href(def.name)}" data-route="${def.name}">${icon(def.icon)}<span>${te(def.label)}</span></a>`);
    }
    // On a phone the header has no room for these two, so the menu carries them.
    nav.append(h('div', { class: 'nav-extra' },
      h('button', { type: 'button', class: 'btn', onclick: () => $('#lookBtn').click() }, t(isRegister() ? 'Classic view' : 'New view')),
      h('select', { 'aria-label': t('Language'), onchange: event => setLanguage(event.target.value) })));
    $('.nav-extra select', nav).innerHTML = languageOptions();
  }

  function pageHead(title, description = '', buttons = '') {
    return `<div class="page-head"><div><h1>${esc(title)}</h1>${description ? `<p>${esc(description)}</p>` : ''}</div><div class="actions">${buttons}</div></div>`;
  }

  function table(headers, rows, options = {}) {
    const body = rows.length ? rows.join('') : `<tr><td colspan="${headers.length}" class="empty-cell">${esc(options.empty || t('Nothing to show.'))}</td></tr>`;
    return `<div class="panel ${options.class || ''}">${options.head ? `<div class="panel-head">${options.head}</div>` : ''}<div class="table-wrap"><table><thead><tr>${headers.map(header => `<th>${esc(header)}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>${options.foot || ''}</div>`;
  }

  /** Active/inactive badge that toggles on click (editactive.php). */
  function toggle(active, attrs = '', enabled = true) {
    const label = active ? t('Active') : t('Inactive');
    if (!enabled) return `<span class="badge ${active ? 'ok' : 'off'}">${esc(label)}</span>`;
    return `<button class="badge toggle ${active ? 'ok' : 'off'}" ${attrs} title="${te(active ? 'Click to deactivate' : 'Click to activate')}">${esc(label)}</button>`;
  }

  function pager(total, page, pageSize, attr = 'data-page') {
    if (!pageSize || total <= pageSize) return '';
    const pages = Math.ceil(total / pageSize);
    const item = (p, label = String(p), disabled = false, current = false) =>
      `<button class="btn mini ${current ? 'primary' : ''}" ${attr}="${p}" ${disabled ? 'disabled' : ''}>${label}</button>`;
    const numbers = [];
    const window = new Set([1, pages, page - 1, page, page + 1, page - 2, page + 2].filter(p => p >= 1 && p <= pages));
    let last = 0;
    for (const p of [...window].sort((a, b) => a - b)) {
      if (p - last > 1) numbers.push('<span class="muted">…</span>');
      numbers.push(item(p, String(p), false, p === page));
      last = p;
    }
    return `<div class="pager"><span class="muted">${te('{from}–{to} of {total}', { from: (page - 1) * pageSize + 1, to: Math.min(total, page * pageSize), total })}</span><div class="actions">${item(page - 1, '‹', page <= 1)}${numbers.join('')}${item(page + 1, '›', page >= pages)}</div></div>`;
  }

  // ---------------------------------------------------------------- modals
  function closeModal() {
    if (modal.open) modal.close();
    modal.innerHTML = '';
  }

  function randomPassword(length = 16) {
    const letters = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    const digits = '23456789';
    const all = `${letters}${digits}`;
    const bytes = new Uint32Array(length);
    crypto.getRandomValues(bytes);
    const chars = Array.from(bytes, value => all[value % all.length]);
    chars[0] = digits[bytes[0] % digits.length];
    chars[1] = digits[bytes[1] % digits.length];
    for (let i = chars.length - 1; i > 0; i--) { const j = bytes[i] % (i + 1); [chars[i], chars[j]] = [chars[j], chars[i]]; }
    return chars.join('');
  }

  /**
   * Generic form dialog.
   * field: { name, label, type: text|email|password|number|select|textarea|checkbox|checklist|static,
   *          options, required, readonly, placeholder, help, wide, generate, confirm, min, list }
   * onSubmit(data) may return { message, reveal: { title, text }, keepOpen }.
   */
  function formModal(title, fields, values, onSubmit, options = {}) {
    // With `options.host` the form opens inside the page instead of a dialog.
    const closeForm = options.host ? options.onClose : closeModal;
    title = options.title || title;
    (options.host || modal).innerHTML = '';
    const form = h('form', { class: 'modal-form', novalidate: false });
    form.innerHTML = `<div class="modal-head"><h2>${esc(title)}</h2><button class="btn ghost" type="button" data-close aria-label="${te('Close')}">${icon('x')}</button></div>${options.intro ? `<div class="modal-intro">${options.intro}</div>` : ''}<div class="modal-body"></div><div class="modal-error" hidden></div><div class="modal-foot"><button class="btn" type="button" data-close>${te('Cancel')}</button><button class="btn primary" type="submit">${esc(options.submitLabel || t('Save'))}</button></div>`;
    const body = $('.modal-body', form);
    const errorBox = $('.modal-error', form);
    for (const field of fields) {
      if (field.hidden) continue;
      const wrapper = h('div', { class: `field ${field.wide ? 'wide' : ''} ${field.type === 'checkbox' ? 'checkbox-field' : ''}` });
      const id = `f_${field.name}`;
      const value = values[field.name];
      if (field.type === 'static') {
        wrapper.innerHTML = `<span class="field-label">${esc(field.label)}</span><div class="static-value">${field.html ?? esc(value ?? '')}</div>`;
        body.append(wrapper);
        continue;
      }
      if (field.type === 'checkbox') {
        wrapper.innerHTML = `<label class="checkbox-row"><input type="checkbox" id="${id}" name="${field.name}" ${value ? 'checked' : ''} ${field.readonly ? 'disabled' : ''}><span>${esc(field.label)}</span></label>${field.help ? `<small class="field-help">${esc(field.help)}</small>` : ''}`;
        body.append(wrapper);
        continue;
      }
      if (field.type === 'checklist') {
        const selected = new Set(value || []);
        wrapper.classList.add('wide');
        wrapper.innerHTML = `<span class="field-label">${esc(field.label)}</span><div class="checklist">${(field.options || []).map(([optValue, optLabel]) => `<label class="checkbox-row"><input type="checkbox" name="${field.name}" value="${esc(optValue)}" ${selected.has(optValue) ? 'checked' : ''}><span>${esc(optLabel)}</span></label>`).join('') || `<span class="muted">${te('Nothing to select.')}</span>`}</div>${field.help ? `<small class="field-help">${esc(field.help)}</small>` : ''}`;
        body.append(wrapper);
        continue;
      }
      wrapper.append(h('label', { class: 'field-label', for: id }, field.label));
      let element;
      if (field.type === 'select') {
        element = h('select', { id, name: field.name });
        for (const [optValue, optLabel] of field.options || []) {
          const option = h('option', { value: optValue }, optLabel);
          if (String(value ?? '') === String(optValue)) option.selected = true;
          element.append(option);
        }
      } else if (field.type === 'textarea') {
        element = h('textarea', { id, name: field.name, rows: field.rows || 4, placeholder: field.placeholder || null });
        element.value = value ?? '';
      } else {
        element = h('input', {
          id, name: field.name, type: field.type || 'text', autocomplete: field.autocomplete || 'off',
          placeholder: field.placeholder || null, min: field.min ?? null, max: field.max ?? null, step: field.step ?? null,
          list: field.list || null, inputmode: field.inputmode || null,
        });
        element.value = value ?? '';
      }
      if (field.required) element.required = true;
      if (field.readonly) element.readOnly = true;
      if (field.maxlength) element.maxLength = field.maxlength;
      if (field.type === 'password' || field.generate) {
        const group = h('div', { class: 'input-action' });
        group.append(element);
        const reveal = h('button', { type: 'button', class: 'btn mini', title: t('Show password'), 'aria-label': t('Show password') });
        reveal.innerHTML = icon('search');
        reveal.onclick = () => { element.type = element.type === 'password' ? 'text' : 'password'; };
        group.append(reveal);
        if (field.generate) {
          const generate = h('button', { type: 'button', class: 'btn mini' });
          generate.innerHTML = `${icon('refresh-cw')}<span>${te('Generate')}</span>`;
          generate.onclick = () => {
            element.value = randomPassword();
            element.type = 'text';
            const confirm = form.elements[`${field.name}_confirm`];
            if (confirm) { confirm.value = element.value; confirm.type = 'text'; }
          };
          group.append(generate);
        }
        wrapper.append(group);
      } else {
        wrapper.append(element);
      }
      const help = h('small', { class: 'field-help', id: `${id}_help` });
      if (field.help) help.textContent = field.help;
      wrapper.append(help);
      body.append(wrapper);
      if (field.confirm) {
        const confirmWrap = h('div', { class: `field ${field.wide ? 'wide' : ''}` });
        confirmWrap.append(h('label', { class: 'field-label', for: `${id}_confirm` }, t('Repeat password')));
        confirmWrap.append(h('input', { id: `${id}_confirm`, name: `${field.name}_confirm`, type: 'password', autocomplete: 'new-password' }));
        body.append(confirmWrap);
      }
    }
    $$('[data-close]', form).forEach(button => { button.onclick = closeForm; });
    form.onsubmit = async event => {
      event.preventDefault();
      const data = {};
      for (const field of fields) {
        if (field.hidden || field.type === 'static') continue;
        if (field.type === 'checkbox') data[field.name] = Boolean(form.elements[field.name]?.checked);
        else if (field.type === 'checklist') data[field.name] = $$(`input[name="${field.name}"]:checked`, form).map(input => input.value);
        else data[field.name] = form.elements[field.name]?.value ?? '';
        if (field.confirm && data[field.name] !== (form.elements[`${field.name}_confirm`]?.value ?? '')) {
          errorBox.textContent = t('The passwords do not match.');
          errorBox.hidden = false;
          return;
        }
      }
      const submit = $('button[type="submit"]', form);
      submit.disabled = true;
      errorBox.hidden = true;
      try {
        const outcome = await onSubmit(data, form);
        if (outcome?.keepOpen) { submit.disabled = false; return; }
        closeForm();
        if (outcome?.reveal) textModal(outcome.reveal.title, outcome.reveal.text, { copy: true, note: outcome.reveal.note });
        else if (outcome?.message !== null) showToast(outcome?.message || 'Saved');
        if (outcome?.refresh !== false) render();
      } catch (error) {
        submit.disabled = false;
        errorBox.textContent = t(error.message);
        errorBox.hidden = false;
      }
    };
    (options.host || modal).append(form);
    if (!options.host) modal.showModal();
    const first = $('input:not([readonly]):not([type=checkbox]),textarea,select', form);
    first?.focus();
    if (options.onReady) options.onReady(form);
    return form;
  }

  function textModal(title, text, options = {}) {
    modal.innerHTML = '';
    const wrapper = h('div');
    wrapper.innerHTML = `<div class="modal-head"><h2>${esc(title)}</h2><button class="btn ghost" type="button" data-close aria-label="${te('Close')}">${icon('x')}</button></div>
      <div class="modal-body modal-body-single">${options.note ? `<p class="muted">${esc(options.note)}</p>` : ''}<div class="codebox">${esc(text || '')}</div></div>
      <div class="modal-foot">${options.copy === false ? '' : `<button class="btn" type="button" data-copy>${te('Copy')}</button>`}<button class="btn primary" type="button" data-close>${te('Close')}</button></div>`;
    $$('[data-close]', wrapper).forEach(button => { button.onclick = closeModal; });
    const copy = $('[data-copy]', wrapper);
    if (copy) copy.onclick = async () => {
      try { await navigator.clipboard.writeText(String(text || '')); showToast('Copied'); }
      catch { showToast('Could not copy to the clipboard', true); }
    };
    modal.append(wrapper);
    modal.showModal();
  }

  function confirmModal(title, message, options = {}) {
    return new Promise(resolve => {
      modal.innerHTML = '';
      const form = h('form');
      const dangerClass = options.danger === false ? 'primary' : 'danger';
      form.innerHTML = `<div class="modal-head"><h2>${esc(title)}</h2><button class="btn ghost" type="button" data-cancel aria-label="${te('Close')}">${icon('x')}</button></div>
        <div class="modal-body modal-body-single"><div class="modal-message">${esc(message)}</div></div>
        <div class="modal-foot"><button class="btn" type="button" data-cancel>${te('Cancel')}</button><button class="btn ${dangerClass}" type="submit">${esc(options.confirmLabel || t('Delete'))}</button></div>`;
      let settled = false;
      const finish = value => { if (settled) return; settled = true; closeModal(); resolve(value); };
      $$('[data-cancel]', form).forEach(button => { button.onclick = () => finish(false); });
      form.onsubmit = event => { event.preventDefault(); finish(true); };
      modal.addEventListener('cancel', event => { event.preventDefault(); finish(false); }, { once: true });
      modal.append(form);
      modal.showModal();
      $('button[type="submit"]', form).focus();
    });
  }

  function promptModal(title, label, value = '', options = {}) {
    return new Promise(resolve => {
      modal.innerHTML = '';
      const form = h('form');
      form.innerHTML = `<div class="modal-head"><h2>${esc(title)}</h2><button class="btn ghost" type="button" data-cancel aria-label="${te('Close')}">${icon('x')}</button></div>
        <div class="modal-body modal-body-single"><label class="field"><span class="field-label">${esc(label)}</span><input name="value" type="${esc(options.type || 'text')}" autocomplete="${esc(options.autocomplete || 'off')}" inputmode="${esc(options.inputmode || 'text')}" required></label>${options.help ? `<div class="muted modal-help">${esc(options.help)}</div>` : ''}</div>
        <div class="modal-foot"><button class="btn" type="button" data-cancel>${te('Cancel')}</button><button class="btn primary" type="submit">${esc(options.submitLabel || t('Continue'))}</button></div>`;
      const input = $('input[name="value"]', form);
      input.value = value || '';
      let settled = false;
      const finish = result => { if (settled) return; settled = true; closeModal(); resolve(result); };
      $$('[data-cancel]', form).forEach(button => { button.onclick = () => finish(null); });
      form.onsubmit = event => { event.preventDefault(); finish(input.value); };
      modal.addEventListener('cancel', event => { event.preventDefault(); finish(null); }, { once: true });
      modal.append(form);
      modal.showModal();
      input.focus();
      input.select();
    });
  }

  // ---------------------------------------------------------------- auth
  async function logout() {
    try { await api.post('/auth/logout'); } catch { /* ignore */ }
    S.me = null;
    S.csrf = '';
    S.cache = {};
    history.replaceState(null, '', location.pathname);
    loginView();
  }

  function recoveryRequestModal() {
    formModal(t('Forgot password'), [
      { name: 'username', label: t('E-mail address'), type: 'email', required: true, autocomplete: 'username' },
      { name: 'kind', label: t('Account type'), type: 'select', options: [['user', t('Mailbox user')], ['admin', t('Administrator')]] },
    ], { kind: 'user' }, async data => {
      await api.post('/auth/recovery/request', data);
      return { refresh: false, message: 'If the account is eligible, a recovery code has been sent to its alternative e-mail address.' };
    }, { submitLabel: t('Send code'), intro: `<p class="muted">${te('A one-time code will be sent to the alternative e-mail address stored for the account.')}</p>` });
  }

  function recoveryResetModal() {
    formModal(t('Set a new password'), [
      { name: 'username', label: t('E-mail address'), type: 'email', required: true, autocomplete: 'username' },
      { name: 'kind', label: t('Account type'), type: 'select', options: [['user', t('Mailbox user')], ['admin', t('Administrator')]] },
      { name: 'token', label: t('Recovery code'), required: true, autocomplete: 'one-time-code' },
      { name: 'new_password', label: t('New password'), type: 'password', required: true, autocomplete: 'new-password', confirm: true },
    ], { kind: 'user' }, async data => {
      await api.post('/auth/recovery/reset', { username: data.username, kind: data.kind, token: data.token, new_password: data.new_password });
      return { refresh: false, message: 'The password has been changed. You can sign in now.' };
    });
  }

  function loginView(notice = '') {
    const runtimeRecovery = true;
    app.innerHTML = `<div class="login-view"><section class="login-panel">
      <div class="login-brand">${icon('mail')}<div><strong>PostfixAdmin-RS</strong><small>${te('Mail server administration')}</small></div></div>
      <form class="login-form" id="loginForm">
        ${notice ? `<div class="notice">${esc(notice)}</div>` : ''}
        <label class="field"><span class="field-label">${te('E-mail address')}</span><input name="username" type="email" required autofocus autocomplete="username"></label>
        <label class="field"><span class="field-label">${te('Password')}</span><input name="password" type="password" required autocomplete="current-password"></label>
        <details class="login-advanced"><summary>${te('Account type')}</summary>
          <select name="kind"><option value="auto">${te('Automatic')}</option><option value="admin">${te('Administrator')}</option><option value="user">${te('Mailbox user')}</option></select>
        </details>
        <button class="btn primary" type="submit">${te('Sign in')}</button>
        <div id="loginErr" class="login-error" role="alert"></div>
        ${runtimeRecovery ? `<div class="login-links"><button class="btn ghost" type="button" id="recoverBtn">${te('Forgot password?')}</button><button class="btn ghost" type="button" id="resetBtn">${te('I have a code')}</button></div>` : ''}
      </form>
      <div class="login-footer"><label class="login-language"><span>${te('Language')}</span><select id="loginLanguage" class="compact-select">${languageOptions()}</select></label><span>v${esc(window.PA_RS?.version || '')}</span></div>
    </section></div>`;
    $('#loginLanguage').onchange = event => setLanguage(event.target.value);
    $('#recoverBtn')?.addEventListener('click', recoveryRequestModal);
    $('#resetBtn')?.addEventListener('click', recoveryResetModal);
    $('#loginForm').onsubmit = async event => {
      event.preventDefault();
      const form = new FormData(event.target);
      const submit = $('button[type="submit"]', event.target);
      submit.disabled = true;
      $('#loginErr').textContent = '';
      try {
        const result = await api.post('/auth/login', { username: form.get('username'), password: form.get('password'), kind: form.get('kind') });
        if (result.mfa_required) {
          const code = await promptModal(t('Two-factor authentication'), t('6-digit code from your authenticator app'), '', { autocomplete: 'one-time-code', inputmode: 'numeric', submitLabel: t('Verify') });
          if (!code) { submit.disabled = false; return; }
          const mfa = await api.post('/auth/mfa', { challenge: result.challenge, code });
          S.csrf = mfa.csrf;
        } else {
          S.csrf = result.csrf;
        }
        await bootAuthed();
      } catch (error) {
        submit.disabled = false;
        $('#loginErr').textContent = t(error.message);
      }
    };
  }

  async function bootAuthed() {
    S.me = await api.get('/auth/me');
    S.csrf = S.me.csrf;
    const runtime = await api.get('/system/features');
    S.features = runtime.features || {};
    S.permissions = runtime.permissions || {};
    S.runtime = runtime;
    S.route = parseHash();
    shell();
    await render();
  }

  window.addEventListener('hashchange', () => { if (S.me) render(); });

  window.UI = {
    S, $, $$, h, api, esc, enc, icon, t, te, showToast, pageHead, table, toggle, pager, formModal, confirmModal,
    promptModal, textModal, closeModal, loginView, bootAuthed, initLanguage, setLanguage, setRoutes, navigate, href, render,
    randomPassword, REGISTER,
  };
})();
