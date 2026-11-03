(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const app = $('#app');
  const modal = $('#modal');
  const toast = $('#toast');

  const S = { me: null, features: {}, csrf: '', page: 'overview', cache: {}, language: 'en', catalog: { messages: {}, patterns: [] }, loading: 0 };
  const LANGUAGES = { en: 'English', pl: 'Polski' };
  const ASSET_ID = document.querySelector('meta[name="pa-rs-asset"]')?.content || '';
  const icon = name => `<svg class="icon" aria-hidden="true"><use href="assets/icons.${ASSET_ID}.svg#icon-${name}"></use></svg>`;
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[c]);

  function translateText(value) {
    const text = String(value ?? '');
    const exact = S.catalog?.messages?.[text];
    if (exact != null) return exact;
    for (const pattern of S.catalog?.patterns || []) {
      try {
        const regex = new RegExp(pattern.match, pattern.flags || '');
        if (regex.test(text)) return text.replace(regex, pattern.replace);
      } catch {}
    }
    return text;
  }

  function translateDom(root) {
    if (!root) return;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    for (const node of nodes) {
      const raw = node.nodeValue || '';
      const match = raw.match(/^(\s*)(.*?)(\s*)$/s);
      if (!match || !match[2]) continue;
      const translated = translateText(match[2]);
      if (translated !== match[2]) node.nodeValue = `${match[1]}${translated}${match[3]}`;
    }
    root.querySelectorAll?.('[title],[aria-label],[placeholder]').forEach(element => {
      for (const attr of ['title', 'aria-label', 'placeholder']) {
        if (!element.hasAttribute(attr)) continue;
        const value = element.getAttribute(attr);
        const translated = translateText(value);
        if (translated !== value) element.setAttribute(attr, translated);
      }
    });
  }

  async function loadLanguage(language) {
    const normalized = String(language || 'en').toLowerCase().split('-')[0];
    const selected = LANGUAGES[normalized] ? normalized : 'en';
    try {
      const response = await fetch(`assets/i18n/${selected}.json`, { cache: 'no-cache' });
      if (!response.ok) throw new Error(`language ${selected}: ${response.status}`);
      const catalog = await response.json();
      S.catalog = { messages: catalog.messages || {}, patterns: catalog.patterns || [] };
      S.language = selected;
    } catch (error) {
      console.warn('i18n catalog load failed', error);
      S.catalog = { messages: {}, patterns: [] };
      S.language = 'en';
    }
    document.documentElement.lang = S.language;
    localStorage.setItem('pa_language', S.language);
  }

  async function initLanguage() {
    const configured = document.documentElement.lang || 'en';
    const selected = localStorage.getItem('pa_language') || configured || 'en';
    await loadLanguage(selected);
  }

  async function setLanguage(language) {
    if (!LANGUAGES[language] || language === S.language) return;
    await loadLanguage(language);
    if (S.me) {
      shell();
      await go(S.page);
    } else {
      loginView();
    }
  }

  const languageOptions = () => Object.entries(LANGUAGES)
    .map(([value, label]) => `<option value="${value}" ${value === S.language ? 'selected' : ''}>${label}</option>`)
    .join('');

  function showToast(message, error = false) {
    toast.textContent = translateText(message);
    toast.classList.toggle('error', error);
    toast.hidden = false;
    clearTimeout(showToast.timer);
    showToast.timer = setTimeout(() => { toast.hidden = true; }, 3500);
  }

  function updateLoading() {
    const bar = $('#routeProgress');
    if (!bar) return;
    const busy = S.loading > 0;
    bar.hidden = !busy;
    document.body.classList.toggle('api-busy', busy);
  }

  function beginLoading() {
    S.loading += 1;
    updateLoading();
  }

  function endLoading() {
    S.loading = Math.max(0, S.loading - 1);
    updateLoading();
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body && !(options.body instanceof FormData)) headers.set('content-type', 'application/json');
    if (options.method && options.method !== 'GET' && S.csrf) headers.set('x-csrf-token', S.csrf);
    beginLoading();
    try {
      const response = await fetch(`api${path}`, { credentials: 'same-origin', ...options, headers });
      if (response.status === 204) return null;
      let data = null;
      try { data = await response.json(); } catch {}
      if (!response.ok) {
        const error = new Error(data?.error?.message || `${response.status} ${response.statusText}`);
        error.code = data?.error?.code;
        throw error;
      }
      return data;
    } finally {
      endLoading();
    }
  }


  function randomPassword(length = 20) {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-';
    const bytes = new Uint32Array(length);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, value => alphabet[value % alphabet.length]).join('');
  }

  function h(tag, attrs = {}, ...children) {
    const element = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (key === 'class') element.className = value;
      else if (key.startsWith('on')) element.addEventListener(key.slice(2), value);
      else if (value != null) element.setAttribute(key, value);
    }
    for (const child of children.flat()) {
      element.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return element;
  }

  function shell() {
    const role = S.me.role.replace('_', ' ');
    app.innerHTML = `<div class="shell">
      <header class="topbar">
        <div id="routeProgress" class="route-progress" hidden><span></span></div>
        <div class="brand">${icon('mail')}<span>PostfixAdmin-RS</span></div>
        <div class="search"><span>${icon('search')}</span><input id="globalSearch" placeholder="Filtruj bieżący widok…"></div>
        <div class="top-actions">
          ${S.runtime?.database_read_only ? '<span class="badge off" title="Połączenie z bazą tylko do odczytu">READ ONLY</span>' : ''}
          <select id="languageSelect" class="compact-select language-select" title="Język" aria-label="Język">${languageOptions()}</select>
          <button class="btn theme-toggle" id="themeBtn" title="Zmień motyw" aria-label="Zmień motyw"></button>
          <div class="who"><strong>${esc(S.me.username)}</strong><span>${esc(role)}</span></div>
          <button class="btn ghost" id="logoutBtn" title="Wyloguj">${icon('log-out')}</button>
        </div>
      </header>
      <div class="body">
        <aside class="sidebar"><nav class="nav" id="nav"></nav></aside>
        <main class="content" id="content"></main>
      </div>
    </div>`;
    $('#logoutBtn').onclick = logout;
    $('#languageSelect').onchange = event => { setLanguage(event.target.value); };
    const updateThemeButton = () => {
      const current = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
      const button = $('#themeBtn');
      const nextLabel = current === 'light' ? 'Przełącz na ciemny motyw' : 'Przełącz na jasny motyw';
      button.innerHTML = `${icon(current === 'light' ? 'moon' : 'sun')}<span class="theme-fallback" aria-hidden="true">${current === 'light' ? '☾' : '☀'}</span>`;
      button.title = nextLabel;
      button.setAttribute('aria-label', nextLabel);
    };
    updateThemeButton();
    $('#themeBtn').onclick = () => {
      const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
      document.documentElement.dataset.theme = next;
      localStorage.setItem('pa_theme', next);
      updateThemeButton();
    };
    $('#globalSearch').oninput = event => {
      const query = event.target.value.toLowerCase();
      $$('#content tbody tr').forEach(row => { row.hidden = !row.textContent.toLowerCase().includes(query); });
    };
    renderNav();
    translateDom(app);
  }

  function renderNav() {
    const nav = $('#nav');
    const items = [
      ['overview', 'inbox', 'Przegląd', true],
      ['domains', 'folder', 'Domeny', S.me.kind === 'admin'],
      ['mailboxes', 'mail', 'Skrzynki', S.me.kind === 'admin'],
      ['aliases', 'forward', 'Aliasy', true],
      ['admins', 'user-round', 'Administratorzy', S.me.role === 'global_admin'],
      ['fetchmail', 'download', 'Fetchmail', S.features.fetchmail && S.me.kind === 'admin'],
      ['vacation', 'calendar-days', 'Vacation', S.features.vacation && (S.me.kind === 'admin' || S.features.vacation_control)],
      ['filters', 'filter', 'Filtry', S.me.kind === 'user' && S.runtime?.sieve?.enabled],
      ['dkim', 'shield-alert', 'DKIM', ((S.features.dkim || S.runtime?.rspamd_dkim?.enabled) && S.me.kind === 'admin') || (S.me.kind === 'user' && S.runtime?.dkim?.user_read_only && (S.features.dkim || S.runtime?.rspamd_dkim?.enabled))],
      ['logs', 'file-text', 'Logi', S.features.logging && S.me.kind === 'admin'],
      ['mail', 'send', 'Wyślij / broadcast', S.features.sendmail && S.me.kind === 'admin'],
      ['security', 'settings', 'Bezpieczeństwo', true],
      ['system', 'package', 'System', S.me.role === 'global_admin'],
    ];
    let group = '';
    for (const [page, iconName, label, visible] of items) {
      if (!visible) continue;
      const nextGroup = ['overview', 'domains', 'mailboxes', 'aliases', 'admins'].includes(page)
        ? 'Zarządzanie'
        : ['fetchmail', 'vacation', 'filters', 'dkim', 'logs', 'mail'].includes(page)
          ? 'Usługi'
          : 'Konto i system';
      if (nextGroup !== group) {
        nav.insertAdjacentHTML('beforeend', `<div class="nav-section">${nextGroup}</div>`);
        group = nextGroup;
      }
      const button = h('button', { 'data-page': page, onclick: () => go(page) });
      button.innerHTML = `${icon(iconName)}<span>${label}</span>`;
      if (page === S.page) button.classList.add('active');
      nav.append(button);
    }
  }

  async function go(page) {
    S.page = page;
    $$('#nav button').forEach(button => button.classList.toggle('active', button.dataset.page === page));
    const content = $('#content');
    content.innerHTML = '<div class="empty">Ładowanie…</div>';
    try {
      await window.PAGES[page]();
      translateDom(content);
    } catch (error) {
      content.innerHTML = `<div class="panel"><div class="empty">${esc(translateText(error.message))}</div></div>`;
      showToast(error.message, true);
    }
  }

  function pageHead(title, description, buttons = '') {
    return `<div class="page-head"><div><h1>${esc(translateText(title))}</h1><p>${esc(translateText(description))}</p></div><div class="actions">${buttons}</div></div>`;
  }

  function table(headers, rows) {
    return `<div class="panel"><div class="table-wrap"><table><thead><tr>${headers.map(header => `<th>${esc(translateText(header))}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div></div>`;
  }

  function closeModal() {
    if (modal.open) modal.close();
    modal.innerHTML = '';
  }

  function formModal(title, fields, values, onSubmit) {
    modal.innerHTML = '';
    const form = h('form');
    form.innerHTML = `<div class="modal-head"><h2>${esc(title)}</h2><button class="btn ghost" type="button" data-close>${icon('x')}</button></div><div class="modal-body"></div><div class="modal-foot"><button class="btn" type="button" data-close>Anuluj</button><button class="btn primary" type="submit">Zapisz</button></div>`;
    const body = $('.modal-body', form);

    for (const field of fields) {
      const label = h('label', { class: `field ${field.wide ? 'wide' : ''}` });
      label.innerHTML = `<span>${esc(field.label)}</span>`;
      let element;
      if (field.type === 'select') {
        element = h('select', { name: field.name });
        for (const [value, optionLabel] of field.options) {
          const option = h('option', { value }, optionLabel);
          if (String(values[field.name] ?? '') === String(value)) option.selected = true;
          element.append(option);
        }
      } else if (field.type === 'textarea') {
        element = h('textarea', { name: field.name });
        element.value = values[field.name] ?? '';
      } else if (field.type === 'checkbox') {
        label.className = `field checkbox-row ${field.wide ? 'wide' : ''}`;
        element = h('input', { type: 'checkbox', name: field.name });
        element.checked = Boolean(values[field.name]);
        label.append(element, h('span', {}, field.help || ''));
        body.append(label);
        continue;
      } else {
        element = h('input', {
          type: field.type || 'text',
          name: field.name,
          autocomplete: field.autocomplete || 'off',
        });
        element.value = values[field.name] ?? '';
        if (field.min != null) element.min = field.min;
        if (field.placeholder) element.placeholder = field.placeholder;
      }
      if (field.required) element.required = true;
      if (field.readonly) element.readOnly = true;
      if (field.generate) {
        const wrapper = h('div', { class: 'input-action' });
        const generate = h('button', { type: 'button', class: 'btn mini' });
        generate.innerHTML = `${icon('refresh-cw')}<span>${translateText('Generuj')}</span>`;
        generate.onclick = () => {
          element.value = randomPassword(field.generateLength || 20);
          element.type = 'text';
          element.focus();
          element.select();
        };
        wrapper.append(element, generate);
        label.append(wrapper);
      } else {
        label.append(element);
      }
      if (field.help) label.append(h('small', { class: 'field-help' }, field.help));
      body.append(label);
    }

    $$('[data-close]', form).forEach(button => { button.onclick = closeModal; });
    form.onsubmit = async event => {
      event.preventDefault();
      const data = {};
      for (const field of fields) {
        const element = form.elements[field.name];
        data[field.name] = field.type === 'checkbox' ? element.checked : element.value;
      }
      const submit = $('button[type="submit"]', form);
      submit.disabled = true;
      try {
        const outcome = await onSubmit(data);
        closeModal();
        if (outcome?.refresh !== false && S.me) await go(S.page);
        if (outcome?.reveal) {
          textModal(outcome.reveal.title || 'Hasło', outcome.reveal.text || '', { copy: true });
        } else {
          showToast(outcome?.message || 'Zapisano');
        }
      } catch (error) {
        submit.disabled = false;
        showToast(error.message, true);
      }
    };
    modal.append(form);
    translateDom(modal);
    modal.showModal();
  }





  function textModal(title, text, options = {}) {
    modal.innerHTML = '';
    const wrapper = h('div');
    wrapper.innerHTML = `<div class="modal-head"><h2>${esc(title)}</h2><button class="btn ghost" type="button" data-close>${icon('x')}</button></div>
      <div class="modal-body modal-body-single"><div class="codebox dns-record">${esc(text || '')}</div></div>
      <div class="modal-foot">${options.copy === false ? '' : '<button class="btn" type="button" data-copy>Skopiuj</button>'}<button class="btn primary" type="button" data-close>Zamknij</button></div>`;
    $$('[data-close]', wrapper).forEach(button => { button.onclick = closeModal; });
    const copy = $('[data-copy]', wrapper);
    if (copy) copy.onclick = async () => {
      try { await navigator.clipboard.writeText(String(text || '')); showToast('Skopiowano'); }
      catch { showToast('Nie udało się skopiować do schowka', true); }
    };
    modal.append(wrapper);
    translateDom(modal);
    modal.showModal();
  }

  function confirmModal(title, message, options = {}) {
    return new Promise(resolve => {
      modal.innerHTML = '';
      const form = h('form');
      const confirmLabel = options.confirmLabel || 'Potwierdź';
      const dangerClass = options.danger === false ? 'primary' : 'danger';
      form.innerHTML = `<div class="modal-head"><h2>${esc(title)}</h2><button class="btn ghost" type="button" data-cancel>${icon('x')}</button></div>
        <div class="modal-body modal-body-single"><div class="modal-message">${esc(message)}</div></div>
        <div class="modal-foot"><button class="btn" type="button" data-cancel>Anuluj</button><button class="btn ${dangerClass}" type="submit">${esc(confirmLabel)}</button></div>`;
      let settled = false;
      const finish = value => {
        if (settled) return;
        settled = true;
        closeModal();
        resolve(value);
      };
      $$('[data-cancel]', form).forEach(button => { button.onclick = () => finish(false); });
      form.onsubmit = event => { event.preventDefault(); finish(true); };
      modal.addEventListener('cancel', event => { event.preventDefault(); finish(false); }, { once: true });
      modal.append(form);
      translateDom(modal);
      modal.showModal();
    });
  }

  function promptModal(title, label, value = '', options = {}) {
    return new Promise(resolve => {
      modal.innerHTML = '';
      const form = h('form');
      form.innerHTML = `<div class="modal-head"><h2>${esc(title)}</h2><button class="btn ghost" type="button" data-cancel>${icon('x')}</button></div>
        <div class="modal-body modal-body-single"><label class="field"><span>${esc(label)}</span><input name="value" type="${esc(options.type || 'text')}" autocomplete="${esc(options.autocomplete || 'off')}" ${options.required === false ? '' : 'required'}></label>${options.help ? `<div class="muted modal-help">${esc(options.help)}</div>` : ''}</div>
        <div class="modal-foot"><button class="btn" type="button" data-cancel>Anuluj</button><button class="btn primary" type="submit">${esc(options.submitLabel || 'Dalej')}</button></div>`;
      const input = $('input[name="value"]', form);
      input.value = value || '';
      let settled = false;
      const finish = result => {
        if (settled) return;
        settled = true;
        closeModal();
        resolve(result);
      };
      $$('[data-cancel]', form).forEach(button => { button.onclick = () => finish(null); });
      form.onsubmit = event => { event.preventDefault(); finish(input.value); };
      modal.addEventListener('cancel', event => { event.preventDefault(); finish(null); }, { once: true });
      modal.append(form);
      translateDom(modal);
      modal.showModal();
      input.focus();
      input.select();
    });
  }

  async function logout() {
    try { await api('/auth/logout', { method: 'POST' }); }
    finally {
      S.me = null;
      S.csrf = '';
      loginView();
    }
  }

  function recoveryRequestModal() {
    formModal('Odzyskiwanie hasła', [
      { name: 'username', label: 'Adres konta', type: 'email', required: true },
      { name: 'kind', label: 'Typ konta', type: 'select', options: [['user', 'Użytkownik skrzynki'], ['admin', 'Administrator']] },
    ], { kind: 'user' }, async data => {
      const result = await api('/auth/recovery/request', { method: 'POST', body: JSON.stringify(data) });
      return { refresh: false, message: result.message || 'Jeśli konto spełnia warunki, kod został wysłany.' };
    });
  }

  function recoveryResetModal() {
    formModal('Ustaw nowe hasło', [
      { name: 'username', label: 'Adres konta', type: 'email', required: true },
      { name: 'kind', label: 'Typ konta', type: 'select', options: [['user', 'Użytkownik skrzynki'], ['admin', 'Administrator']] },
      { name: 'token', label: 'Kod odzyskiwania', required: true, autocomplete: 'one-time-code' },
      { name: 'new_password', label: 'Nowe hasło', type: 'password', required: true, autocomplete: 'new-password' },
    ], { kind: 'user' }, async data => {
      await api('/auth/recovery/reset', { method: 'POST', body: JSON.stringify(data) });
      return { refresh: false, message: 'Hasło zostało zmienione.' };
    });
  }

  function loginView() {
    app.innerHTML = `<div class="login-view"><section class="login-panel">
      <div class="login-brand">${icon('mail')}<div><strong>PostfixAdmin-RS</strong><small>Panel administracyjny poczty</small></div></div>
      <form class="login-form" id="loginForm">
        <label class="field"><span>Login</span><input name="username" type="email" required autofocus autocomplete="username"></label>
        <label class="field"><span>Hasło</span><input name="password" type="password" required autocomplete="current-password"></label>
        <label class="field"><span>Typ konta</span><select name="kind"><option value="admin">Administrator</option><option value="user">Użytkownik skrzynki</option></select></label>
        <button class="btn primary" type="submit">Zaloguj</button>
        <div class="actions"><button class="btn ghost" type="button" id="recoverBtn">Odzyskaj hasło</button><button class="btn ghost" type="button" id="resetBtn">Mam kod</button></div>
        <div id="loginErr" class="muted"></div>
      </form>
      <div class="login-footer"><label class="login-language"><span>Język</span><select id="loginLanguage" class="compact-select">${languageOptions()}</select></label><span>PostfixAdmin-RS ${esc(window.PA_RS?.version || '')}</span></div>
    </section></div>`;

    translateDom(app);
    $('#loginLanguage').onchange = event => { setLanguage(event.target.value); };
    $('#recoverBtn').onclick = recoveryRequestModal;
    $('#resetBtn').onclick = recoveryResetModal;
    $('#loginForm').onsubmit = async event => {
      event.preventDefault();
      const form = new FormData(event.target);
      try {
        const result = await api('/auth/login', { method: 'POST', body: JSON.stringify(Object.fromEntries(form)) });
        if (result.mfa_required) {
          const code = await promptModal('Weryfikacja TOTP', 'Kod 6-cyfrowy', '', { autocomplete: 'one-time-code', submitLabel: 'Zweryfikuj' });
          if (!code) return;
          const mfa = await api('/auth/mfa', { method: 'POST', body: JSON.stringify({ challenge: result.challenge, code }) });
          S.csrf = mfa.csrf;
        } else {
          S.csrf = result.csrf;
        }
        await bootAuthed();
      } catch (error) {
        $('#loginErr').textContent = translateText(error.message);
      }
    };
  }

  async function bootAuthed() {
    S.me = await api('/auth/me');
    S.csrf = S.me.csrf;
    const runtime = await api('/system/features');
    S.features = runtime.features;
    S.runtime = runtime;
    shell();
    go(S.page);
  }

  window.UI = {
    S, api, esc, icon, showToast, go, pageHead, table, formModal, confirmModal, promptModal, textModal, closeModal, loginView, bootAuthed,
    t: translateText, translateDom, initLanguage, setLanguage,
  };
})();
