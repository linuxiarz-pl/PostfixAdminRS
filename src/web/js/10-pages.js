(() => {
  'use strict';
  const {
    S, $, $$, api, esc, enc, icon, t, te, showToast, pageHead, table, toggle, pager, formModal, confirmModal,
    promptModal, textModal, navigate, href, render,
  } = window.UI;

  // ------------------------------------------------------------------ utils
  const isAdmin = () => S.me?.kind === 'admin';
  const isGlobal = () => S.me?.role === 'global_admin';
  const isUser = () => S.me?.kind === 'user';
  const F = name => Boolean(S.features?.[name]);
  const P = name => Boolean(S.permissions?.[name]);
  const D = name => S.runtime?.defaults?.[name];
  const multiplier = () => Number(D('quota_multiplier') || 1024000);
  const mbFromBytes = bytes => Math.round(Number(bytes || 0) / multiplier());
  const lines = value => String(value || '').split(/[\n,;]+/).map(item => item.trim()).filter(Boolean);
  const yesNo = value => (value ? t('Yes') : t('No'));
  const fmtDate = value => (value ? String(value).replace('T', ' ').slice(0, 16) : '');

  function limitLabel(value) {
    const n = Number(value);
    if (n === 0) return '∞';
    if (n < 0) return t('disabled');
    return String(n);
  }

  function quotaLabelMb(value) {
    const n = Number(value);
    if (n === 0) return t('unlimited');
    if (n < 0) return t('disabled');
    return `${n} MB`;
  }

  function usage(value, limit, options = {}) {
    const n = Number(limit);
    const unlimited = !n || n <= 0;
    const pct = unlimited ? 0 : Math.max(0, Math.min(100, Math.round((Number(value) / n) * 100)));
    const medium = Number(D('quota_level_med_pct') ?? 55);
    const high = Number(D('quota_level_high_pct') ?? 90);
    const level = unlimited ? 'normal' : (pct >= high ? 'high' : (pct >= medium ? 'medium' : 'normal'));
    const label = options.label || `${value} / ${n < 0 ? t('disabled') : (unlimited ? '∞' : n)}`;
    return `<div class="progress-cell" title="${esc(label)}"><div class="progress-meta">${options.icon ? icon(options.icon) : ''}<span>${esc(label)}</span>${!unlimited ? `<strong>${pct}%</strong>` : ''}</div><progress class="progress-track ${unlimited ? 'unlimited' : ''} ${level}" max="100" value="${unlimited ? 100 : pct}"></progress></div>`;
  }

  function mailboxUsage(row) {
    const limit = Number(row.quota_mb);
    const used = row.used_quota_bytes == null ? null : mbFromBytes(row.used_quota_bytes);
    if (used == null) return `<span class="metric-inline">${icon('archive')}${esc(quotaLabelMb(limit))}</span>`;
    return usage(used, limit, { icon: 'archive', label: `${used} / ${limit > 0 ? `${limit} MB` : quotaLabelMb(limit)}` });
  }

  const STATUS_LABELS = {
    undeliverable: 'Undeliverable', external: 'External', vacation: 'Vacation', disabled: 'Disabled',
    expired: 'Password expired', popimap: 'POP/IMAP',
  };
  const STATUS_HINTS = {
    undeliverable: 'At least one local destination does not exist',
    external: 'Forwards to a domain outside your administration',
    vacation: 'Auto-reply is active', disabled: 'Mailbox is disabled', expired: 'The mailbox password has expired',
    popimap: 'Delivered to the mailbox (POP/IMAP)',
  };
  const statusBadges = list => (list || []).map(item => {
    const key = item.startsWith('custom:') ? 'custom' : item;
    const label = key === 'custom' ? item.slice(7) : t(STATUS_LABELS[key] || item);
    const cls = { undeliverable: 'warn', external: '', vacation: 'info', disabled: 'off', expired: 'warn', popimap: 'ok' }[key] ?? '';
    return `<span class="badge ${cls}" title="${te(STATUS_HINTS[key] || '')}">${esc(label)}</span>`;
  }).join(' ');

  const btn = (act, label, iconName, extra = '') => `<button class="btn mini action-btn ${extra}" data-act="${act}" title="${esc(label)}">${icon(iconName)}<span>${esc(label)}</span></button>`;

  /** Bind [data-act] buttons inside rows marked with data-key to handlers. */
  function bindRows(root, rows, keyAttr, handlers) {
    $$(`[${keyAttr}]`, root).forEach(rowEl => {
      const row = rows[Number(rowEl.getAttribute(keyAttr))];
      if (!row) return;
      $$('[data-act]', rowEl).forEach(button => {
        const handler = handlers[button.dataset.act];
        if (handler) button.onclick = async event => {
          event.preventDefault();
          event.stopPropagation();
          try { await handler(row, button); } catch (error) { showToast(error.message, true); }
        };
      });
    });
  }

  async function domainsCached(force = false) {
    if (!isAdmin()) return [];
    if (force || !S.cache.domains) S.cache.domains = await api.get('/domains');
    return S.cache.domains;
  }
  const invalidateDomains = () => { delete S.cache.domains; };

  async function mailboxOptions() {
    const page = await api.get('/mailboxes?page_size=0');
    return page.items.map(item => item.username);
  }

  function datalist(id, values) {
    return `<datalist id="${id}">${values.map(value => `<option value="${esc(value)}"></option>`).join('')}</datalist>`;
  }

  const motd = () => {
    const text = isGlobal() ? D('motd_superadmin') : (isAdmin() ? D('motd_admin') : D('motd_user'));
    return text ? `<div class="notice motd">${esc(text)}</div>` : '';
  };

  // ------------------------------------------------------------------ overview
  async function overview(_args, _q, content) {
    if (isUser()) return userOverview(content);
    const [stats, domains] = await Promise.all([api.get('/overview'), domainsCached(true)]);
    const top = domains.slice(0, 12);
    content.innerHTML = pageHead(t('Overview'), t('Signed in as {user}', { user: S.me.username })) + motd() +
      `<div class="cards">
        <a class="card link-card" href="${href('domains')}"><div class="k">${te('Domains')}</div><div class="v">${stats.domains}</div></a>
        <div class="card"><div class="k">${te('Mailboxes')}</div><div class="v">${stats.mailboxes}</div></div>
        <div class="card"><div class="k">${te('Aliases')}</div><div class="v">${stats.aliases}</div></div>
        ${F('alias_domain') ? `<div class="card"><div class="k">${te('Alias domains')}</div><div class="v">${stats.alias_domains}</div></div>` : ''}
      </div><div class="spacer"></div>` +
      table([t('Domain'), t('Mailboxes'), t('Aliases'), t('Quota'), t('Status')], top.map(row =>
        `<tr class="clickable" data-href="${href(['virtual', row.domain])}"><td><a href="${href(['virtual', row.domain])}" class="mono">${esc(row.domain)}</a></td>
          <td>${usage(row.mailbox_count, row.mailboxes, { icon: 'mail' })}</td>
          <td>${usage(row.alias_count, row.aliases, { icon: 'forward' })}</td>
          <td>${F('domain_quota') && F('quota') ? usage(row.quota_used_mb ?? row.quota_allocated_mb, row.quota, { icon: 'archive', label: `${row.quota_used_mb ?? row.quota_allocated_mb} / ${quotaLabelMb(row.quota)}` }) : ''}</td>
          <td>${row.active ? `<span class="badge ok">${te('Active')}</span>` : `<span class="badge off">${te('Inactive')}</span>`}${row.backupmx ? ` <span class="badge">${te('Backup MX')}</span>` : ''}</td></tr>`),
      { head: `<span>${te('Your domains')}</span>${domains.length > top.length ? `<a href="${href('domains')}">${te('Show all ({n})', { n: domains.length })}</a>` : ''}`, empty: t('No domains yet.') });
    $$('tr[data-href]', content).forEach(row => { row.onclick = event => { if (!event.target.closest('a,button')) location.hash = row.dataset.href; }; });
  }

  async function userOverview(content) {
    const me = await api.get(`/mailboxes/${enc(S.me.username)}`);
    const canName = P('edit_own_name');
    content.innerHTML = pageHead(t('My mailbox'), me.username) + motd() +
      `<div class="cards user-cards">
        <div class="card"><div class="k">${te('Quota')}</div>${mailboxUsage(me)}</div>
        <a class="card link-card" href="${href('forwarding')}"><div class="k">${te('Forwarding')}</div><div class="v small-value">${me.forward_to.length ? te('{n} address(es)', { n: me.forward_to.length }) : te('None')}</div></a>
        ${P('edit_own_vacation') ? `<a class="card link-card" href="${href('vacation')}"><div class="k">${te('Auto-reply')}</div><div class="v small-value">${me.vacation_active ? te('Active') : te('Inactive')}</div></a>` : ''}
        <a class="card link-card" href="${href('security')}"><div class="k">${te('Two-factor authentication')}</div><div class="v small-value">${me.totp_enabled ? te('Enabled') : te('Disabled')}</div></a>
      </div><div class="spacer"></div>
      <div class="panel"><div class="panel-head"><span>${te('Account')}</span>${canName ? `<button class="btn mini" id="editName">${icon('square-pen')}${te('Change name')}</button>` : ''}</div>
        <div class="facts panel-pad">
          <div><span>${te('Name')}</span><strong>${esc(me.name || '')}</strong></div>
          <div><span>${te('E-mail address')}</span><strong class="mono">${esc(me.username)}</strong></div>
          ${me.smtp_active == null ? '' : `<div><span>${te('Sending (SMTP)')}</span><strong>${yesNo(me.smtp_active)}</strong></div>`}
          ${F('password_expiration') ? `<div><span>${te('Password expires')}</span><strong>${me.password_expiry && !me.password_expiry.startsWith('9999') ? esc(fmtDate(me.password_expiry)) : te('Never')}</strong></div>` : ''}
          <div><span>${te('Recovery e-mail')}</span><strong>${esc(me.email_other || '')}</strong></div>
          <div><span>${te('Delivery')}</span><strong>${me.deliver_to_mailbox ? te('Stored in mailbox') : te('Forward only')}${me.forward_to.length ? ` + ${esc(me.forward_to.join(', '))}` : ''}</strong></div>
        </div></div>`;
    $('#editName', content)?.addEventListener('click', () => formModal(t('Change name'), [
      { name: 'name', label: t('Name'), maxlength: 255 },
    ], { name: me.name }, async data => { await api.put('/account/name', { name: data.name }); return { message: 'Name changed' }; }));
  }

  // ------------------------------------------------------------------ domains
  async function domainsPage(_args, query, content) {
    const rows = await domainsCached(true);
    const filter = String(query.filter || '').toLowerCase();
    const shown = rows.filter(row => !filter || row.domain.includes(filter) || String(row.description || '').toLowerCase().includes(filter));
    const quota = F('quota');
    const showMax = quota && !F('domain_list_hide_maxquota');
    const showDomainQuota = quota && F('domain_quota');
    const showExpiry = F('password_expiration') && !F('domain_list_hide_password_expiry');
    const showDns = Number(S.features.domain_dns_status_check || 0) > 0;
    const headers = [t('Domain'), t('Description'), t('Aliases'), t('Mailboxes')];
    if (showDomainQuota) headers.push(t('Domain quota'));
    if (showMax) headers.push(t('Max. mailbox quota'));
    if (F('transport')) headers.push(t('Transport'));
    headers.push(t('Backup MX'));
    if (showExpiry) headers.push(t('Password expiry'));
    if (showDns) headers.push('DNS');
    headers.push(t('Active'), '');
    content.innerHTML = pageHead(t('Domains'), t('{n} domain(s)', { n: rows.length }),
      `<input class="compact-input" id="domainFilter" type="search" placeholder="${te('Filter…')}" value="${esc(query.filter || '')}">${P('manage_domains') ? `<button id="addDomain" class="btn primary">${icon('plus')}${te('New domain')}</button>` : ''}`) +
      table(headers, shown.map((row, index) => {
        const cells = [
          `<td><a class="mono strong" href="${href(['virtual', row.domain])}">${esc(row.domain)}</a></td>`,
          `<td>${esc(row.description)}</td>`,
          `<td data-label="${te('Aliases')}">${usage(row.alias_count, row.aliases, { icon: 'forward' })}</td>`,
          `<td data-label="${te('Mailboxes')}">${usage(row.mailbox_count, row.mailboxes, { icon: 'mail' })}</td>`,
        ];
        if (showDomainQuota) {
          const used = row.quota_used_mb ?? row.quota_allocated_mb;
          cells.push(`<td>${usage(used, row.quota, { icon: 'archive', label: `${used} / ${quotaLabelMb(row.quota)}` })}</td>`);
        }
        if (showMax) cells.push(`<td>${esc(quotaLabelMb(row.maxquota))}</td>`);
        if (F('transport')) cells.push(`<td>${esc(row.transport || '')}</td>`);
        cells.push(`<td>${yesNo(row.backupmx)}</td>`);
        if (showExpiry) cells.push(`<td>${row.password_expiry ? te('{n} days', { n: row.password_expiry }) : te('Never')}</td>`);
        if (showDns) cells.push(`<td>${row.dns_active == null ? '<span class="badge">?</span>' : (row.dns_active ? '<span class="badge ok">OK</span>' : `<span class="badge warn">${te('Error')}</span>`)} <button class="btn mini ghost" data-act="dns" title="${te('Check DNS now')}">${icon('refresh-cw')}</button></td>`);
        cells.push(`<td>${toggle(row.active, 'data-act="active"', P('manage_domains'))}</td>`);
        cells.push(`<td class="actions-cell">${P('manage_domains') ? btn('edit', t('Edit'), 'square-pen') + btn('delete', t('Delete'), 'trash', 'danger') : ''}</td>`);
        return `<tr data-row="${index}">${cells.join('')}</tr>`;
      }), { empty: t('No domains found.'), class: 'domain-table' });
    const filterInput = $('#domainFilter', content);
    filterInput.oninput = () => {
      clearTimeout(filterInput.timer);
      filterInput.timer = setTimeout(() => navigate('domains', { filter: filterInput.value.trim() }, true), 250);
    };
    $('#addDomain', content)?.addEventListener('click', () => domainForm());
    bindRows(content, shown, 'data-row', {
      edit: row => domainForm(row),
      active: async row => { await api.post(`/domains/${enc(row.domain)}/active`, { active: !row.active }); invalidateDomains(); render(); },
      dns: async row => {
        const result = await api.post(`/domains/${enc(row.domain)}/dns-refresh`);
        showToast(result.active ? t('DNS check passed') : t('DNS check failed'), !result.active);
        invalidateDomains(); render();
      },
      delete: async row => {
        if (!await confirmModal(t('Delete domain'), t('Delete {domain} together with all mailboxes, aliases, alias domains and log entries? This cannot be undone.', { domain: row.domain }))) return;
        await api.del(`/domains/${enc(row.domain)}`);
        invalidateDomains();
        showToast('Domain deleted');
        render();
      },
    });
  }

  function domainForm(row = null) {
    const quota = F('quota');
    const limitHelp = t('-1 = disabled, 0 = unlimited');
    const fields = [
      { name: 'domain', label: t('Domain'), required: true, readonly: Boolean(row), placeholder: 'example.com' },
      { name: 'description', label: t('Description'), maxlength: 255 },
      { name: 'aliases', label: t('Aliases'), type: 'number', min: -1, help: limitHelp },
      { name: 'mailboxes', label: t('Mailboxes'), type: 'number', min: -1, help: limitHelp },
      { name: 'maxquota', label: t('Max. mailbox quota (MB)'), type: 'number', min: -1, help: limitHelp, hidden: !quota },
      { name: 'quota', label: t('Domain quota (MB)'), type: 'number', min: -1, help: limitHelp, hidden: !(quota && F('domain_quota')) },
      { name: 'transport', label: t('Transport'), type: 'select', options: (D('transport_options') || []).map(item => [item, item]), hidden: !F('transport') },
      { name: 'password_expiry', label: t('Password expiry (days)'), type: 'number', min: 0, help: t('0 = passwords never expire'), hidden: !F('password_expiration') },
      { name: 'backupmx', label: t('Mail server is backup MX'), type: 'checkbox' },
      { name: 'active', label: t('Active'), type: 'checkbox' },
      { name: 'default_aliases', label: t('Add default aliases'), type: 'checkbox', help: (D('default_aliases') || []).join(', '), hidden: Boolean(row) },
    ];
    const r = row || {};
    formModal(row ? t('Edit domain') : t('New domain'), fields, {
      domain: r.domain || '', description: r.description || '',
      aliases: r.aliases ?? 10, mailboxes: r.mailboxes ?? 10, maxquota: r.maxquota ?? 10, quota: r.quota ?? 2048,
      transport: r.transport || D('transport_default') || 'virtual', password_expiry: r.password_expiry ?? 0,
      backupmx: Boolean(r.backupmx), active: row ? row.active : true, default_aliases: true,
    }, async data => {
      const body = {
        domain: data.domain.trim().toLowerCase(), description: data.description,
        aliases: Number(data.aliases), mailboxes: Number(data.mailboxes), backupmx: data.backupmx, active: data.active,
      };
      if (quota) body.maxquota = Number(data.maxquota);
      if (quota && F('domain_quota')) body.quota = Number(data.quota);
      if (F('transport')) body.transport = data.transport;
      if (F('password_expiration')) body.password_expiry = Number(data.password_expiry || 0);
      if (!row) body.default_aliases = data.default_aliases;
      if (row) await api.put(`/domains/${enc(row.domain)}`, body); else await api.post('/domains', body);
      invalidateDomains();
      return { message: row ? 'Domain updated' : 'Domain created' };
    });
    if (!row && !S.cache.domainDefaultsLoaded) S.cache.domainDefaultsLoaded = true;
  }

  // ------------------------------------------------------------------ virtual list (domain workspace)
  async function virtualPage(args, query, content) {
    const domains = await domainsCached();
    if (!domains.length) {
      content.innerHTML = pageHead(t('Virtual list'), '') + `<div class="empty">${te(isGlobal() ? 'No domains yet.' : 'No domains are assigned to you.')}</div>`;
      return;
    }
    const domainName = args[0] || S.cache.lastDomain || domains[0].domain;
    const domain = domains.find(row => row.domain === domainName);
    if (!domain) { navigate(['virtual', domains[0].domain], null, true); return; }
    S.cache.lastDomain = domain.domain;
    const q = String(query.q || '');
    const mp = Number(query.mp || 1);
    const ap = Number(query.ap || 1);
    const status = String(query.status || '');
    const pageSize = Number(D('page_size') || 25);
    const qs = new URLSearchParams({ domain: domain.domain, page_size: String(pageSize) });
    if (q) qs.set('q', q);
    const [mailboxes, aliases, aliasDomains] = await Promise.all([
      api.get(`/mailboxes?${qs}&page=${mp}`),
      api.get(`/aliases?${qs}&page=${ap}${status ? `&status=${enc(status)}` : ''}`),
      F('alias_domain') ? api.get(`/alias-domains?domain=${enc(domain.domain)}`) : Promise.resolve([]),
    ]);
    const go = changes => navigate(['virtual', domain.domain], { q, mp, ap, status, ...changes }, true);
    const quota = F('quota');
    const canFwd = P('edit_mailbox_forwarding');
    const canVacation = P('edit_vacation');

    const domainPicker = `<select id="domainSelect" class="compact-select">${domains.map(row => `<option value="${esc(row.domain)}" ${row.domain === domain.domain ? 'selected' : ''}>${esc(row.domain)}</option>`).join('')}</select>`;
    const head = pageHead(domain.domain, domain.description || t('Mailboxes, aliases and alias domains'),
      `${domainPicker}<form id="vsearch" class="inline-search"><input type="search" name="q" placeholder="${te('Search in this domain…')}" value="${esc(q)}"></form>`);
    const facts = `<div class="cards compact-cards">
      <div class="card"><div class="k">${te('Mailboxes')}</div>${usage(domain.mailbox_count, domain.mailboxes, { icon: 'mail' })}</div>
      <div class="card"><div class="k">${te('Aliases')}</div>${usage(domain.alias_count, domain.aliases, { icon: 'forward' })}</div>
      ${quota && F('domain_quota') ? `<div class="card"><div class="k">${te('Domain quota')}</div>${usage(domain.quota_used_mb ?? domain.quota_allocated_mb, domain.quota, { icon: 'archive', label: `${domain.quota_used_mb ?? domain.quota_allocated_mb} / ${quotaLabelMb(domain.quota)}` })}</div>` : ''}
      <div class="card"><div class="k">${te('Status')}</div><div class="v small-value">${domain.active ? te('Active') : te('Inactive')}${domain.backupmx ? ` · ${te('Backup MX')}` : ''}${quota ? ` · ${te('max. {q}', { q: quotaLabelMb(domain.maxquota) })}` : ''}</div></div>
    </div>`;

    // alias domains
    let aliasDomainHtml = '';
    if (F('alias_domain')) {
      const isAliasDomain = aliasDomains.some(row => row.alias_domain === domain.domain);
      aliasDomainHtml = table([t('Alias domain'), t('Target domain'), t('Description'), t('Modified'), t('Active'), ''],
        aliasDomains.map((row, index) => `<tr data-ad="${index}"><td class="mono">${row.alias_domain === domain.domain ? esc(row.alias_domain) : `<a href="${href(['virtual', row.alias_domain])}">${esc(row.alias_domain)}</a>`}</td><td class="mono">${row.target_domain === domain.domain ? esc(row.target_domain) : `<a href="${href(['virtual', row.target_domain])}">${esc(row.target_domain)}</a>`}</td><td>${esc(row.description)}</td><td class="muted">${esc(fmtDate(row.modified))}</td><td>${toggle(row.active, 'data-act="active"')}</td><td class="actions-cell">${btn('edit', t('Edit'), 'square-pen')}${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`),
        { head: `<span>${te('Alias domains')}</span>${!isAliasDomain ? `<button class="btn mini" id="addAliasDomain">${icon('plus')}${te('Add alias domain')}</button>` : ''}`, empty: t('This domain has no alias domains.') });
    }

    // aliases
    const statusFilter = `<select id="aliasStatus" class="compact-select"><option value="">${te('All')}</option><option value="active" ${status === 'active' ? 'selected' : ''}>${te('Active')}</option><option value="inactive" ${status === 'inactive' ? 'selected' : ''}>${te('Inactive')}</option></select>`;
    const aliasHead = `<span>${te('Aliases')} <span class="muted">(${aliases.total})</span></span><div class="actions">${statusFilter}<button class="btn mini" id="deleteInactive">${icon('trash')}${te('Delete inactive')}</button><button class="btn mini primary" id="addAlias">${icon('plus')}${te('Add alias')}</button></div>`;
    const aliasTable = table([t('Alias'), t('To'), t('Description'), ...(F('show_status') ? [t('Status')] : []), t('Modified'), t('Active'), ''],
      aliases.items.map((row, index) => `<tr data-alias="${index}"><td class="mono">${row.catch_all ? `<span class="badge info">${te('catch-all')}</span> ` : ''}${esc(row.catch_all ? `*@${row.domain}` : row.address)}${row.technical ? ` <span class="badge" title="${te('Default alias')}">${te('system')}</span>` : ''}</td><td class="goto-cell">${row.goto.map(item => `<div class="mono">${esc(item)}</div>`).join('')}</td><td>${esc(row.description)}</td>${F('show_status') ? `<td>${statusBadges(row.status)}</td>` : ''}<td class="muted">${esc(fmtDate(row.modified))}</td><td>${toggle(row.active, 'data-act="active"', row.can_edit)}</td><td class="actions-cell">${row.can_edit ? btn('edit', t('Edit'), 'square-pen') : ''}${row.can_delete ? btn('delete', t('Delete'), 'trash', 'danger') : ''}</td></tr>`),
      { head: aliasHead, empty: q ? t('No aliases match the search.') : t('This domain has no aliases.'), foot: pager(aliases.total, aliases.page, aliases.page_size, 'data-ap') });

    // mailboxes
    const mailboxHead = `<span>${te('Mailboxes')} <span class="muted">(${mailboxes.total})</span></span><button class="btn mini primary" id="addMailbox">${icon('plus')}${te('Add mailbox')}</button>`;
    const mbHeaders = [t('E-mail address'), t('Name'), ...(quota ? [t('Quota')] : []), t('Forwarding'), ...(F('vacation') ? [t('Auto-reply')] : []), ...(F('password_expiration') ? [t('Password expires')] : []), t('Modified'), t('Active'), ''];
    const mailboxTable = table(mbHeaders, mailboxes.items.map((row, index) => {
      const fwd = row.forward_to.length
        ? `${row.deliver_to_mailbox ? '' : `<span class="badge warn">${te('forward only')}</span> `}${row.forward_to.map(item => `<div class="mono">${esc(item)}</div>`).join('')}`
        : '';
      return `<tr data-mb="${index}"><td class="mono">${esc(row.username)}${row.smtp_active === false ? ` <span class="badge off" title="${te('Sending disabled')}">SMTP</span>` : ''}${row.totp_enabled ? ` <span class="badge" title="${te('Two-factor authentication enabled')}">2FA</span>` : ''}</td>
        <td>${esc(row.name)}</td>
        ${quota ? `<td>${mailboxUsage(row)}</td>` : ''}
        <td class="goto-cell">${fwd}</td>
        ${F('vacation') ? `<td>${row.vacation_active ? `<span class="badge info">${te('Active')}</span>` : ''}</td>` : ''}
        ${F('password_expiration') ? `<td>${row.password_expired ? `<span class="badge warn">${te('expired')}</span>` : esc(row.password_expiry && !row.password_expiry.startsWith('9999') ? fmtDate(row.password_expiry) : t('Never'))}</td>` : ''}
        <td class="muted">${esc(fmtDate(row.modified))}</td>
        <td>${toggle(row.active, 'data-act="active"')}</td>
        <td class="actions-cell">${btn('edit', t('Edit'), 'square-pen')}${canFwd ? btn('forward', t('Forwarding'), 'forward') : ''}${canVacation ? btn('vacation', t('Auto-reply'), 'calendar-days') : ''}${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`;
    }), { head: mailboxHead, empty: q ? t('No mailboxes match the search.') : t('This domain has no mailboxes.'), foot: pager(mailboxes.total, mailboxes.page, mailboxes.page_size, 'data-mp') });

    content.innerHTML = head + facts + '<div class="spacer"></div>' + aliasDomainHtml + (aliasDomainHtml ? '<div class="spacer"></div>' : '') + aliasTable + '<div class="spacer"></div>' + mailboxTable;

    $('#domainSelect', content).onchange = event => navigate(['virtual', event.target.value]);
    $('#vsearch', content).onsubmit = event => { event.preventDefault(); go({ q: new FormData(event.target).get('q'), mp: 1, ap: 1 }); };
    $('#aliasStatus', content).onchange = event => go({ status: event.target.value, ap: 1 });
    $$('[data-ap]', content).forEach(button => { button.onclick = () => go({ ap: Number(button.dataset.ap) }); });
    $$('[data-mp]', content).forEach(button => { button.onclick = () => go({ mp: Number(button.dataset.mp) }); });
    $('#addMailbox', content).onclick = () => mailboxForm(domain.domain);
    $('#addAlias', content).onclick = () => aliasForm(domain.domain);
    $('#addAliasDomain', content)?.addEventListener('click', () => aliasDomainForm(domain.domain, null, domains));
    $('#deleteInactive', content).onclick = async () => {
      if (!await confirmModal(t('Delete inactive aliases'), t('Delete all inactive aliases of {domain}? Mailbox aliases and protected aliases are skipped.', { domain: domain.domain }))) return;
      const result = await api.post(`/aliases/delete-inactive/${enc(domain.domain)}`);
      showToast(t('Deleted: {d}, skipped: {s}', { d: result.deleted, s: result.skipped }));
      invalidateDomains();
      render();
    };
    bindRows(content, aliasDomains, 'data-ad', {
      edit: row => aliasDomainForm(domain.domain, row, domains),
      active: async row => { await api.post(`/alias-domains/${enc(row.alias_domain)}/active`, { active: !row.active }); render(); },
      delete: async row => {
        if (!await confirmModal(t('Delete alias domain'), t('Delete the alias domain {a} → {b}?', { a: row.alias_domain, b: row.target_domain }))) return;
        await api.del(`/alias-domains/${enc(row.alias_domain)}`);
        render();
      },
    });
    bindRows(content, aliases.items, 'data-alias', {
      edit: row => aliasForm(domain.domain, row),
      active: async row => { await api.post(`/aliases/${enc(row.address)}/active`, { active: !row.active }); render(); },
      delete: async row => {
        if (!await confirmModal(t('Delete alias'), t('Delete the alias {a}?', { a: row.address }))) return;
        await api.del(`/aliases/${enc(row.address)}`);
        invalidateDomains();
        render();
      },
    });
    bindRows(content, mailboxes.items, 'data-mb', {
      edit: row => mailboxForm(domain.domain, row),
      forward: row => forwardingForm(row),
      vacation: row => navigate(['vacation', row.username]),
      active: async row => { await api.post(`/mailboxes/${enc(row.username)}/active`, { active: !row.active }); render(); },
      delete: async row => {
        if (!await confirmModal(t('Delete mailbox'), t('Delete the mailbox {m}? Its alias, auto-reply, fetchmail entries and quota data are removed as well. Mail files on the server are only removed by a configured deletion hook.', { m: row.username }))) return;
        await api.del(`/mailboxes/${enc(row.username)}`);
        invalidateDomains();
        showToast('Mailbox deleted');
        render();
      },
    });
  }

  function aliasDomainForm(currentDomain, row, domains) {
    const options = domains.map(item => [item.domain, item.domain]);
    formModal(row ? t('Edit alias domain') : t('Add alias domain'), [
      { name: 'alias_domain', label: t('Alias domain'), type: row ? 'text' : 'select', options, readonly: Boolean(row), help: t('Mail to any address of this domain is delivered to the same address in the target domain.') },
      { name: 'target_domain', label: t('Target domain'), type: 'select', options },
      { name: 'description', label: t('Description'), maxlength: 255 },
      { name: 'active', label: t('Active'), type: 'checkbox' },
    ], {
      alias_domain: row?.alias_domain || currentDomain,
      target_domain: row?.target_domain || (domains.find(item => item.domain !== currentDomain)?.domain || ''),
      description: row?.description || '', active: row ? row.active : true,
    }, async data => {
      const body = { alias_domain: data.alias_domain, target_domain: data.target_domain, description: data.description, active: data.active };
      if (row) await api.put(`/alias-domains/${enc(row.alias_domain)}`, body); else await api.post('/alias-domains', body);
      return { message: 'Alias domain saved' };
    });
  }

  async function mailboxForm(domain, row = null, options = {}) {
    const hint = await api.get(`/mailboxes/quota-hint?domain=${enc(domain)}${row ? `&username=${enc(row.username)}` : ''}`);
    const quotaHelp = !hint.quota_enabled ? '' : (hint.allowed_mb > 0
      ? t('Maximum: {n} MB', { n: hint.allowed_mb })
      : (hint.allowed_mb < 0 ? t('Quota is disabled for this domain (use -1)') : t('0 = unlimited')));
    const hookManagesPassword = Boolean(D('mailbox_postpassword_hook'));
    const fields = [
      row ? { name: 'username', label: t('E-mail address'), readonly: true }
        : { name: 'local_part', label: t('Mailbox name'), required: true, help: `@${domain}`, placeholder: 'john.doe' },
      { name: 'name', label: t('Name'), maxlength: 255 },
      { name: 'password', label: row ? t('New password (leave empty to keep)') : t('Password'), type: 'password', autocomplete: 'new-password',
        required: !row && !F('generate_password'), generate: true, confirm: true, hidden: Boolean(row) && hookManagesPassword,
        help: !row && F('generate_password') ? t('Leave empty to generate a password') : t('At least {n} characters, {l} letters and {d} digits', { n: D('password_min_length') ?? 5, l: D('password_min_letters') ?? 3, d: D('password_min_digits') ?? 2 }) },
      { name: 'quota', label: t('Quota (MB)'), type: 'number', min: -1, help: quotaHelp, hidden: !hint.quota_enabled },
      { name: 'email_other', label: t('Alternative e-mail (password recovery)'), type: 'email', hidden: !F('forgotten_user_password_reset') },
      { name: 'active', label: t('Active'), type: 'checkbox' },
      { name: 'smtp_active', label: t('Allow sending mail (SMTP)'), type: 'checkbox', hidden: !F('smtp_active_flag') },
      { name: 'send_welcome', label: t('Send welcome e-mail'), type: 'checkbox', hidden: Boolean(row) },
    ];
    formModal(row ? t('Edit mailbox') : t('Add mailbox to {domain}', { domain }), fields, {
      username: row?.username || '', local_part: '', name: row?.name || '', password: '',
      quota: row ? row.quota_mb : hint.default_mb, email_other: row?.email_other || '',
      active: row ? row.active : true, smtp_active: row ? row.smtp_active !== false : true, send_welcome: true,
    }, async data => {
      const body = { name: data.name, active: data.active };
      if (hint.quota_enabled) body.quota = Number(data.quota);
      if (F('smtp_active_flag')) body.smtp_active = data.smtp_active;
      if (F('forgotten_user_password_reset')) body.email_other = data.email_other;
      if (data.password) body.password = data.password;
      if (row) {
        await api.put(`/mailboxes/${enc(row.username)}`, body);
        invalidateDomains();
        return { message: 'Mailbox updated' };
      }
      body.domain = domain;
      body.local_part = data.local_part.trim().toLowerCase();
      body.send_welcome = data.send_welcome;
      const result = await api.post('/mailboxes', body);
      invalidateDomains();
      const warnings = (result.warnings || []).map(item => t(item)).join(' ');
      if (warnings) showToast(warnings, true);
      if (result.password) return { reveal: { title: t('Mailbox {m} created', { m: result.username }), text: result.password, note: t('Password – copy it now, it will not be shown again.') } };
      return { message: 'Mailbox created' };
    }, options);
  }

  function forwardingForm(row, own = false) {
    formModal(own ? t('Forwarding') : t('Forwarding for {m}', { m: row.username }), [
      { name: 'forward_to', label: t('Forward to (one address per line)'), type: 'textarea', rows: 5, wide: true, placeholder: 'someone@example.org' },
      { name: 'deliver_to_mailbox', label: t('Keep a copy in the mailbox (forward and store)'), type: 'checkbox' },
    ], { forward_to: row.forward_to.join('\n'), deliver_to_mailbox: row.deliver_to_mailbox }, async data => {
      await api.put(`/mailboxes/${enc(row.username)}/forwarding`, { forward_to: lines(data.forward_to), deliver_to_mailbox: data.deliver_to_mailbox });
      return { message: 'Forwarding saved' };
    });
  }

  async function aliasForm(domain, row = null, options = {}) {
    let stored = '';
    if (!row) {
      try { stored = (await api.get('/preferences')).find(item => item.key === 'alias_goto_default')?.value || ''; } catch { stored = ''; }
    }
    formModal(row ? t('Edit alias') : t('Add alias to {domain}', { domain }), [
      row ? { name: 'address', label: t('Alias'), readonly: true }
        : { name: 'local_part', label: t('Alias'), required: true, help: t('@{domain} — use * for a catch-all alias', { domain }), placeholder: 'info' },
      { name: 'goto', label: t('To (one address per line)'), type: 'textarea', rows: 5, wide: true, required: true, help: t('A catch-all may forward to a whole domain: @otherdomain.tld') },
      { name: 'description', label: t('Description'), maxlength: 255 },
      { name: 'active', label: t('Active'), type: 'checkbox' },
      { name: 'save_goto_default', label: t('Remember these destinations for new aliases'), type: 'checkbox', hidden: Boolean(row), help: stored ? t('Currently stored: {v}', { v: stored }) : '' },
    ], {
      address: row ? (row.catch_all ? `*@${row.domain}` : row.address) : '', local_part: '',
      goto: row ? row.goto.join('\n') : stored.split(',').join('\n'), description: row?.description || '',
      active: row ? row.active : true, save_goto_default: false,
    }, async data => {
      const body = { goto: lines(data.goto), description: data.description, active: data.active };
      if (row) {
        await api.put(`/aliases/${enc(row.address)}`, body);
        return { message: 'Alias updated' };
      }
      await api.post('/aliases', { ...body, domain, local_part: data.local_part.trim().toLowerCase(), save_goto_default: data.save_goto_default });
      invalidateDomains();
      return { message: 'Alias created' };
    }, options);
  }

  // ------------------------------------------------------------------ search
  async function searchPage(_args, query, content) {
    const q = String(query.q || '').trim();
    const searchInput = $('#globalSearch');
    if (searchInput && searchInput.value !== q) searchInput.value = q;
    if (!q) { content.innerHTML = pageHead(t('Search'), '') + `<div class="empty">${te('Enter a search term in the search field above.')}</div>`; return; }
    const [domains, mailboxes, aliases] = await Promise.all([
      domainsCached(),
      api.get(`/mailboxes?q=${enc(q)}&page_size=50`),
      api.get(`/aliases?q=${enc(q)}&page_size=50`),
    ]);
    const matchingDomains = domains.filter(row => row.domain.includes(q.toLowerCase()));
    content.innerHTML = pageHead(t('Search results for “{q}”', { q }), t('Searches addresses, names and forwarding targets in your domains')) +
      (matchingDomains.length ? `${table([t('Domain'), t('Mailboxes'), t('Aliases')], matchingDomains.map(row => `<tr><td><a class="mono" href="${href(['virtual', row.domain])}">${esc(row.domain)}</a></td><td>${row.mailbox_count}</td><td>${row.alias_count}</td></tr>`), { head: te('Domains') })}<div class="spacer"></div>` : '') +
      table([t('E-mail address'), t('Name'), t('Forwarding'), t('Active')], mailboxes.items.map(row => `<tr><td><a class="mono" href="${href(['virtual', row.domain], { q: row.username })}">${esc(row.username)}</a></td><td>${esc(row.name)}</td><td class="goto-cell">${row.forward_to.map(item => `<div class="mono">${esc(item)}</div>`).join('') || ''}</td><td>${yesNo(row.active)}</td></tr>`), { head: `${te('Mailboxes')} <span class="muted">(${mailboxes.total})</span>`, empty: t('No mailboxes found.') }) +
      '<div class="spacer"></div>' +
      table([t('Alias'), t('To'), t('Active')], aliases.items.map(row => `<tr><td><a class="mono" href="${href(['virtual', row.domain], { q: row.address.replace(/^@/, '') })}">${esc(row.catch_all ? `*@${row.domain}` : row.address)}</a></td><td class="goto-cell">${row.goto.map(item => `<div class="mono">${esc(item)}</div>`).join('')}</td><td>${yesNo(row.active)}</td></tr>`), { head: `${te('Aliases')} <span class="muted">(${aliases.total})</span>`, empty: t('No aliases found.') });
  }

  // ------------------------------------------------------------------ admins
  async function adminsPage(_args, _q, content) {
    const [rows, domains] = await Promise.all([api.get('/admins'), domainsCached()]);
    content.innerHTML = pageHead(t('Administrators'), t('Global and domain administrators'), `<button id="addAdmin" class="btn primary">${icon('plus')}${te('New administrator')}</button>`) +
      table([t('Administrator'), t('Role'), t('Domains'), ...(F('totp') ? ['2FA'] : []), t('Active'), ''], rows.map((row, index) => `<tr data-row="${index}"><td class="mono">${esc(row.username)}</td>
        <td>${row.superadmin ? `<span class="badge ok">${te('Global administrator')}</span>` : te('Domain administrator')}</td>
        <td>${row.superadmin ? `<span class="muted">${te('all')}</span>${row.domains.length ? ` + ${row.domains.length}` : ''}` : (row.domains.map(d => `<span class="badge">${esc(d)}</span>`).join(' ') || '')}</td>
        ${F('totp') ? `<td>${row.totp_enabled ? '<span class="badge ok">TOTP</span>' : ''}</td>` : ''}
        <td>${toggle(row.active, 'data-act="active"', row.username !== S.me.username)}</td>
        <td class="actions-cell">${btn('edit', t('Edit'), 'square-pen')}${row.username !== S.me.username ? btn('delete', t('Delete'), 'trash', 'danger') : ''}</td></tr>`), { empty: t('No administrators.') });
    $('#addAdmin', content).onclick = () => adminForm(null, domains);
    bindRows(content, rows, 'data-row', {
      edit: row => adminForm(row, domains),
      active: async row => { await api.post(`/admins/${enc(row.username)}/active`, { active: !row.active }); render(); },
      delete: async row => {
        if (!await confirmModal(t('Delete administrator'), t('Delete the administrator {a}?', { a: row.username }))) return;
        await api.del(`/admins/${enc(row.username)}`);
        render();
      },
    });
  }

  function adminForm(row, domains) {
    formModal(row ? t('Edit administrator') : t('New administrator'), [
      { name: 'username', label: t('E-mail address'), type: 'email', required: true, readonly: Boolean(row) },
      { name: 'password', label: row ? t('New password (leave empty to keep)') : t('Password'), type: 'password', required: !row, autocomplete: 'new-password', generate: true, confirm: true },
      { name: 'superadmin', label: t('Global administrator (all domains)'), type: 'checkbox' },
      { name: 'domains', label: t('Domains'), type: 'checklist', options: domains.map(item => [item.domain, item.domain]) },
      { name: 'email_other', label: t('Alternative e-mail (password recovery)'), type: 'email', hidden: !F('forgotten_admin_password_reset') },
      { name: 'active', label: t('Active'), type: 'checkbox' },
    ], {
      username: row?.username || '', password: '', superadmin: Boolean(row?.superadmin), domains: row?.domains || [],
      email_other: row?.email_other || '', active: row ? row.active : true,
    }, async data => {
      const body = {
        username: data.username.trim().toLowerCase(), password: data.password || null, superadmin: data.superadmin,
        domains: data.domains, active: data.active, email_other: data.email_other || '', phone: row?.phone || '',
      };
      if (row) await api.put(`/admins/${enc(row.username)}`, body); else await api.post('/admins', body);
      return { message: 'Administrator saved' };
    });
  }

  // ------------------------------------------------------------------ fetchmail
  async function fetchmailPage(_args, _q, content) {
    const rows = await api.get('/fetchmail');
    content.innerHTML = pageHead(t('Fetchmail'), t('Retrieve mail from remote POP3/IMAP accounts'), `<button id="addFetch" class="btn primary">${icon('plus')}${te('New entry')}</button>`) +
      table([t('Mailbox'), t('Server'), t('User'), t('Protocol'), 'SSL', t('Interval'), t('Last result'), t('Active'), ''],
        rows.map((row, index) => `<tr data-row="${index}"><td class="mono">${esc(row.mailbox)}</td><td>${esc(row.src_server)}${row.src_port ? `:${row.src_port}` : ''}</td><td>${esc(row.src_user)}</td><td>${esc(row.protocol || '')}</td><td>${yesNo(row.usessl)}</td><td>${te('{n} min', { n: row.poll_time })}</td><td class="muted small">${esc(row.returned_text || '')}</td><td>${row.active ? `<span class="badge ok">${te('Active')}</span>` : `<span class="badge off">${te('Inactive')}</span>`}</td><td class="actions-cell">${btn('edit', t('Edit'), 'square-pen')}${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`),
        { empty: t('No fetchmail entries.') });
    $('#addFetch', content).onclick = () => fetchForm();
    bindRows(content, rows, 'data-row', {
      edit: row => fetchForm(row),
      delete: async row => {
        if (!await confirmModal(t('Delete fetchmail entry'), t('Delete the fetchmail entry {u}@{s}?', { u: row.src_user, s: row.src_server }))) return;
        await api.del(`/fetchmail/${row.id}`);
        render();
      },
    });
  }

  async function fetchForm(row = {}) {
    const mailboxes = await mailboxOptions();
    const advanced = F('fetchmail_extra_options');
    formModal(row.id ? t('Edit fetchmail entry') : t('New fetchmail entry'), [
      { name: 'mailbox', label: t('Target mailbox'), required: true, list: 'fetchMailboxes' },
      { name: 'src_server', label: t('Server'), required: true },
      { name: 'src_port', label: t('Port'), type: 'number', min: 0, help: t('Empty = protocol default') },
      { name: 'protocol', label: t('Protocol'), type: 'select', options: [['POP3', 'POP3'], ['IMAP', 'IMAP'], ['POP2', 'POP2'], ['ETRN', 'ETRN'], ['AUTO', 'AUTO']] },
      { name: 'src_auth', label: t('Authentication'), type: 'select', options: ['password', 'kerberos_v5', 'kerberos', 'kerberos_v4', 'gssapi', 'cram-md5', 'otp', 'ntlm', 'msn', 'ssh', 'any'].map(item => [item, item]) },
      { name: 'src_user', label: t('User'), required: true },
      { name: 'src_password', label: row.id ? t('Password (leave empty to keep)') : t('Password'), type: 'password', required: !row.id },
      { name: 'src_folder', label: t('Folder') },
      { name: 'poll_time', label: t('Poll every (minutes)'), type: 'number', min: 1 },
      { name: 'usessl', label: t('Use SSL/TLS'), type: 'checkbox' },
      { name: 'sslcertck', label: t('Verify the server certificate'), type: 'checkbox' },
      { name: 'keep', label: t('Keep messages on the server'), type: 'checkbox' },
      { name: 'fetchall', label: t('Fetch all messages (also already seen)'), type: 'checkbox' },
      { name: 'extra_options', label: t('Extra options'), wide: true, hidden: !advanced },
      { name: 'mda', label: 'MDA', wide: true, hidden: !advanced },
      { name: 'active', label: t('Active'), type: 'checkbox' },
    ], {
      mailbox: row.mailbox || '', src_server: row.src_server || '', src_port: row.src_port || '', protocol: row.protocol || 'POP3',
      src_auth: row.src_auth || 'password', src_user: row.src_user || '', src_password: '', src_folder: row.src_folder || '',
      poll_time: row.poll_time || 10, usessl: row.id ? row.usessl : true, sslcertck: row.id ? row.sslcertck : true,
      keep: row.id ? row.keep : true, fetchall: Boolean(row.fetchall), extra_options: row.extra_options || '', mda: row.mda || '',
      active: row.id ? row.active : true,
    }, async data => {
      const body = {
        mailbox: data.mailbox.trim().toLowerCase(), src_server: data.src_server.trim(), src_port: data.src_port ? Number(data.src_port) : null,
        src_auth: data.src_auth, src_user: data.src_user, src_password: data.src_password, src_folder: data.src_folder,
        poll_time: Number(data.poll_time || 10), fetchall: data.fetchall, keep: data.keep, protocol: data.protocol,
        usessl: data.usessl, sslcertck: data.sslcertck, sslcertpath: row.sslcertpath || '', sslfingerprint: row.sslfingerprint || '',
        extra_options: data.extra_options || '', mda: data.mda || '', active: data.active,
      };
      if (row.id) await api.put(`/fetchmail/${row.id}`, body); else await api.post('/fetchmail', body);
      return { message: 'Fetchmail entry saved' };
    }, { intro: datalist('fetchMailboxes', mailboxes) });
  }

  // ------------------------------------------------------------------ vacation
  const INTERVAL_LABELS = { 0: 'Reply once (per sender)', 1: 'Reply to every message', 86400: 'Reply once per day', 604800: 'Reply once per week' };
  const intervalLabel = seconds => (INTERVAL_LABELS[seconds] ? t(INTERVAL_LABELS[seconds]) : t('Reply at most every {n} seconds', { n: seconds }));

  async function vacationPage(args, _q, content) {
    if (isUser()) return vacationEditor(S.me.username, content, false);
    if (args[0]) return vacationEditor(args[0], content, true);
    const mailboxes = await mailboxOptions();
    content.innerHTML = pageHead(t('Auto-reply'), t('Choose the mailbox whose auto-reply (vacation) you want to edit')) +
      `<div class="panel panel-pad"><form id="vacPick" class="inline-form"><input name="mailbox" list="vacMailboxes" type="email" required placeholder="user@example.com" autocomplete="off">${datalist('vacMailboxes', mailboxes)}<button class="btn primary">${icon('calendar-days')}${te('Edit auto-reply')}</button></form></div>`;
    $('#vacPick', content).onsubmit = event => {
      event.preventDefault();
      navigate(['vacation', String(new FormData(event.target).get('mailbox')).trim().toLowerCase()]);
    };
  }

  async function vacationEditor(mailbox, content, adminMode) {
    const existing = await api.get(`/vacation/${enc(mailbox)}`);
    const today = new Date();
    const local = date => new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    const row = existing || {
      subject: t('Out of office'), body: t('I am currently out of the office and will reply after my return.'),
      interval_time: (D('vacation_choice_of_reply') || [0])[0], active_from: local(today), active_until: local(new Date(today.getTime() + 7 * 86400000)), active: false,
    };
    const toInput = value => String(value || '').replace(' ', 'T').slice(0, 16);
    const choices = D('vacation_choice_of_reply') || [0, 604800];
    content.innerHTML = pageHead(t('Auto-reply'), adminMode ? mailbox : t('Automatic reply while you are away'), adminMode ? `<a class="btn" href="${href(['virtual', mailbox.split('@')[1]])}">${icon('arrow-left')}${te('Back')}</a>` : '') +
      `<div class="panel panel-pad"><div class="status-line">${existing?.active ? `<span class="badge info">${te('Active')}</span> ${te('Auto-reply is switched on')}` : `<span class="badge off">${te('Inactive')}</span> ${te('Auto-reply is switched off')}`}</div>
      <form id="vacationForm" class="form-grid">
        <label class="field"><span class="field-label">${te('From')}</span><input name="active_from" type="datetime-local" required value="${esc(toInput(row.active_from))}"></label>
        <label class="field"><span class="field-label">${te('Until')}</span><input name="active_until" type="datetime-local" required value="${esc(toInput(row.active_until))}"></label>
        <label class="field wide"><span class="field-label">${te('Subject')}</span><input name="subject" required maxlength="255" value="${esc(row.subject)}"></label>
        <label class="field wide"><span class="field-label">${te('Message')}</span><textarea name="body" rows="8" required>${esc(row.body)}</textarea></label>
        <label class="field"><span class="field-label">${te('Reply type')}</span><select name="interval_time">${choices.map(value => `<option value="${value}" ${Number(row.interval_time) === Number(value) ? 'selected' : ''}>${esc(intervalLabel(value))}</option>`).join('')}</select></label>
        <div class="field wide panel-actions"><button class="btn primary" type="submit" name="go" value="on">${icon('check-circle')}${te(existing?.active ? 'Save' : 'Going away')}</button>${existing?.active ? `<button class="btn" type="button" id="vacationOff">${icon('arrow-left')}${te('Coming back')}</button>` : ''}</div>
      </form></div>`;
    $('#vacationForm', content).onsubmit = async event => {
      event.preventDefault();
      const form = new FormData(event.target);
      try {
        await api.put(`/vacation/${enc(mailbox)}`, {
          email: mailbox, subject: form.get('subject'), body: form.get('body'),
          active_from: form.get('active_from'), active_until: form.get('active_until'),
          interval_time: Number(form.get('interval_time')), active: true,
        });
        showToast('Auto-reply activated');
        render();
      } catch (error) { showToast(error.message, true); }
    };
    $('#vacationOff', content)?.addEventListener('click', async () => {
      try { await api.del(`/vacation/${enc(mailbox)}`); showToast('Auto-reply switched off'); render(); }
      catch (error) { showToast(error.message, true); }
    });
  }

  // ------------------------------------------------------------------ user forwarding
  async function forwardingPage(_args, _q, content) {
    const me = await api.get(`/mailboxes/${enc(S.me.username)}`);
    content.innerHTML = pageHead(t('Forwarding'), t('Forward incoming mail to other addresses')) +
      `<div class="panel panel-pad"><form id="fwdForm" class="form-grid">
        <label class="field wide"><span class="field-label">${te('Forward to (one address per line)')}</span><textarea name="forward_to" rows="6" placeholder="someone@example.org">${esc(me.forward_to.join('\n'))}</textarea></label>
        <label class="field wide checkbox-row"><input type="checkbox" name="deliver" ${me.deliver_to_mailbox ? 'checked' : ''}><span>${te('Keep a copy in my mailbox (forward and store)')}</span></label>
        <div class="field wide panel-actions"><button class="btn primary">${icon('check-circle')}${te('Save')}</button></div>
      </form></div>`;
    $('#fwdForm', content).onsubmit = async event => {
      event.preventDefault();
      const form = new FormData(event.target);
      try {
        await api.put(`/mailboxes/${enc(S.me.username)}/forwarding`, { forward_to: lines(form.get('forward_to')), deliver_to_mailbox: form.get('deliver') === 'on' });
        showToast('Forwarding saved');
        render();
      } catch (error) { showToast(error.message, true); }
    };
  }

  // ------------------------------------------------------------------ logs
  async function logsPage(_args, query, content) {
    const domains = await domainsCached();
    const domain = String(query.domain || '');
    const page = Number(query.page || 1);
    const q = String(query.q || '');
    const data = await api.get(`/logs?page=${page}&page_size=50${domain ? `&domain=${enc(domain)}` : ''}${q ? `&q=${enc(q)}` : ''}`);
    content.innerHTML = pageHead(t('Log'), t('Changes made through the administration interface'),
      `<form id="logFilter" class="inline-form"><select name="domain" class="compact-select"><option value="">${te('All domains')}</option>${domains.map(row => `<option ${row.domain === domain ? 'selected' : ''}>${esc(row.domain)}</option>`).join('')}</select><input type="search" name="q" placeholder="${te('Filter…')}" value="${esc(q)}"><button class="btn">${icon('filter')}${te('Filter')}</button></form>`) +
      table([t('Time'), t('Administrator'), t('Domain'), t('Action'), t('Data')], data.items.map(row => `<tr><td class="mono nowrap">${esc(fmtDate(row.timestamp))}</td><td>${esc(row.username)}</td><td>${esc(row.domain)}</td><td><span class="badge">${esc(row.action)}</span></td><td class="mono small">${esc(row.data)}</td></tr>`),
        { empty: t('No log entries.'), foot: pager(data.total, data.page, data.page_size) });
    $('#logFilter', content).onsubmit = event => {
      event.preventDefault();
      const form = new FormData(event.target);
      navigate('logs', { domain: form.get('domain'), q: form.get('q') });
    };
    $$('[data-page]', content).forEach(button => { button.onclick = () => navigate('logs', { domain, q, page: button.dataset.page }); });
  }

  // ------------------------------------------------------------------ send mail / broadcast
  async function mailPage(args, _q, content) {
    const domains = await domainsCached();
    const broadcastAllowed = isGlobal();
    content.innerHTML = pageHead(t('Send mail'), t('Send a message through the configured SMTP server')) +
      `<div class="two-col">
        <div class="panel panel-pad"><h3>${te('Send e-mail')}</h3><form id="sendForm" class="stack-form">
          <label class="field"><span class="field-label">${te('To')}</span><input name="to" type="email" required></label>
          <label class="field"><span class="field-label">${te('Subject')}</span><input name="subject" required></label>
          <label class="field"><span class="field-label">${te('Message')}</span><textarea name="body" rows="8" required></textarea></label>
          <div><button class="btn primary">${icon('send')}${te('Send')}</button></div>
        </form></div>
        ${broadcastAllowed ? `<div class="panel panel-pad"><h3>${te('Broadcast message')}</h3><form id="broadcastForm" class="stack-form">
          <label class="field"><span class="field-label">${te('Sender name')}</span><input name="name" value="Postmaster" required></label>
          <label class="field"><span class="field-label">${te('Subject')}</span><input name="subject" required></label>
          <div class="field"><span class="field-label">${te('Domains')}</span><div class="checklist">${domains.map(row => `<label class="checkbox-row"><input type="checkbox" name="domains" value="${esc(row.domain)}" checked><span>${esc(row.domain)}</span></label>`).join('')}</div></div>
          <label class="field"><span class="field-label">${te('Message')}</span><textarea name="message" rows="6" required></textarea></label>
          <label class="checkbox-row"><input name="mailboxes_only" type="checkbox"><span>${te('Only mailboxes (not alias destinations)')}</span></label>
          <div><button class="btn primary">${icon('send')}${te('Send to all')}</button></div>
        </form></div>` : ''}
      </div>`;
    $('#sendForm', content).onsubmit = async event => {
      event.preventDefault();
      const data = Object.fromEntries(new FormData(event.target));
      try { await api.post('/mail/send', data); showToast('Message sent'); event.target.reset(); }
      catch (error) { showToast(error.message, true); }
    };
    $('#broadcastForm', content)?.addEventListener('submit', async event => {
      event.preventDefault();
      const fd = new FormData(event.target);
      const body = { name: fd.get('name'), subject: fd.get('subject'), message: fd.get('message'), domains: fd.getAll('domains'), mailboxes_only: fd.get('mailboxes_only') === 'on' };
      if (!body.domains.length) { showToast('Select at least one domain', true); return; }
      if (!await confirmModal(t('Broadcast message'), t('Send this message to all recipients in {n} domain(s)?', { n: body.domains.length }), { danger: false, confirmLabel: t('Send') })) return;
      try {
        const result = await api.post('/mail/broadcast', body);
        showToast(t('Sent: {s}, failed: {f}', { s: result.sent, f: result.failed }), result.failed > 0);
      } catch (error) { showToast(error.message, true); }
    });
  }

  // ------------------------------------------------------------------ security
  async function securityPage(_args, _q, content) {
    const [appPasswords, exceptions, me] = await Promise.all([
      F('app_passwords') && isUser() ? api.get('/security/app-passwords') : Promise.resolve([]),
      F('totp') ? api.get('/security/totp-exceptions') : Promise.resolve([]),
      api.get('/auth/me'),
    ]);
    const hookManaged = isUser() && Boolean(D('mailbox_postpassword_hook')) && false;
    content.innerHTML = pageHead(t('Security'), t('Password, two-factor authentication and application passwords')) +
      `<div class="two-col">
        <div class="panel panel-pad"><h3>${te('Change password')}</h3>${hookManaged ? '' : `<form id="passwordForm" class="stack-form">
          <label class="field"><span class="field-label">${te('Current password')}</span><input name="current_password" type="password" autocomplete="current-password" required></label>
          <label class="field"><span class="field-label">${te('New password')}</span><input name="new_password" type="password" autocomplete="new-password" required></label>
          <label class="field"><span class="field-label">${te('Repeat password')}</span><input name="confirm_password" type="password" autocomplete="new-password" required></label>
          <small class="field-help">${te('At least {n} characters, {l} letters and {d} digits', { n: D('password_min_length') ?? 5, l: D('password_min_letters') ?? 3, d: D('password_min_digits') ?? 2 })}</small>
          <div><button class="btn primary" type="submit">${icon('shield-alert')}${te('Change password')}</button></div>
        </form>`}</div>
        ${F('totp') ? `<div class="panel panel-pad"><h3>${te('Two-factor authentication (TOTP)')}</h3>
          <p class="status-line">${me.totp_enabled ? `<span class="badge ok">${te('Enabled')}</span>` : `<span class="badge off">${te('Disabled')}</span>`}</p>
          <p class="muted">${te('Protect the sign-in with a one-time code from an authenticator app.')}</p>
          <div class="actions">${me.totp_enabled ? `<button id="totpOffBtn" class="btn danger">${te('Disable')}</button>` : `<button id="totpBtn" class="btn primary">${te('Set up')}</button>`}</div></div>` : ''}
      </div>` +
      (F('totp') ? `<div class="spacer"></div>${table([t('IP address'), t('Account'), t('Description'), ''], exceptions.map((row, index) => `<tr data-ex="${index}"><td class="mono">${esc(row.ip)}</td><td>${esc(row.username || t('all'))}</td><td>${esc(row.description)}</td><td class="actions-cell">${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`), { head: `<span>${te('TOTP exceptions (trusted IP addresses)')}</span><button class="btn mini" id="addException">${icon('plus')}${te('Add')}</button>`, empty: t('No exceptions.') })}` : '') +
      (F('app_passwords') && isUser() ? `<div class="spacer"></div>${table([t('Description'), ''], appPasswords.map((row, index) => `<tr data-app="${index}"><td>${esc(row.description)}</td><td class="actions-cell">${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`), { head: `<span>${te('Application passwords')}</span><button class="btn mini" id="addAppPassword">${icon('plus')}${te('Add')}</button>`, empty: t('No application passwords.') })}` : '');

    $('#passwordForm', content)?.addEventListener('submit', async event => {
      event.preventDefault();
      const form = new FormData(event.target);
      if (form.get('new_password') !== form.get('confirm_password')) { showToast('The passwords do not match.', true); return; }
      try {
        await api.post('/security/password', { current_password: form.get('current_password'), new_password: form.get('new_password') });
        event.target.reset();
        showToast('Password changed');
      } catch (error) { showToast(error.message, true); }
    });
    $('#totpBtn', content)?.addEventListener('click', async () => {
      const setup = await api.post('/security/totp/setup');
      formModal(t('Set up two-factor authentication'), [
        { name: 'secret', label: t('Secret key'), type: 'static', wide: true, html: `<code class="mono select-all">${esc(setup.secret)}</code>` },
        { name: 'uri', label: t('Link for the authenticator app'), type: 'static', wide: true, html: `<a class="mono small break" href="${esc(setup.otpauth_uri)}">${esc(setup.otpauth_uri)}</a>` },
        { name: 'code', label: t('6-digit code'), required: true, autocomplete: 'one-time-code', inputmode: 'numeric' },
        { name: 'current_password', label: t('Current password'), type: 'password', required: true, autocomplete: 'current-password' },
      ], {}, async data => {
        await api.post('/security/totp/confirm', { secret: setup.secret, code: data.code, current_password: data.current_password });
        return { message: 'Two-factor authentication enabled' };
      }, { intro: `<p class="muted">${te('Add the key to your authenticator app (e.g. by opening the link on your phone), then enter the code it shows.')}</p>` });
    });
    $('#totpOffBtn', content)?.addEventListener('click', () => formModal(t('Disable two-factor authentication'), [
      { name: 'current_password', label: t('Current password'), type: 'password', required: true },
    ], {}, async data => { await api.del('/security/totp', data); return { message: 'Two-factor authentication disabled' }; }, { submitLabel: t('Disable') }));
    $('#addException', content)?.addEventListener('click', () => formModal(t('TOTP exception'), [
      { name: 'ip', label: t('IP address'), required: true },
      { name: 'username', label: t('Account (empty = all your accounts)'), hidden: !isAdmin() },
      { name: 'description', label: t('Description'), wide: true },
      { name: 'current_password', label: t('Current password'), type: 'password', required: true },
    ], {}, async data => {
      await api.post('/security/totp-exceptions', { ip: data.ip, username: data.username || null, description: data.description || '', current_password: data.current_password });
      return { message: 'Saved' };
    }));
    $('#addAppPassword', content)?.addEventListener('click', () => formModal(t('New application password'), [
      { name: 'description', label: t('Description (e.g. phone)'), required: true },
      { name: 'password', label: t('Application password'), type: 'password', required: true, generate: true },
      { name: 'current_password', label: t('Current password'), type: 'password', required: true },
    ], {}, async data => {
      await api.post('/security/app-passwords', data);
      return { reveal: { title: t('Application password created'), text: data.password, note: t('Use this password in the application instead of your mailbox password.') } };
    }));
    bindRows(content, exceptions, 'data-ex', {
      delete: async row => { if (!await confirmModal(t('Delete exception'), t('Delete the exception for {ip}?', { ip: row.ip }))) return; await api.del(`/security/totp-exceptions/${row.id}`); render(); },
    });
    bindRows(content, appPasswords, 'data-app', {
      delete: async row => { if (!await confirmModal(t('Delete application password'), t('Delete the application password “{d}”?', { d: row.description }))) return; await api.del(`/security/app-passwords/${row.id}`); render(); },
    });
  }

  // ------------------------------------------------------------------ system
  async function systemPage(_args, _q, content) {
    const [schema, runtime] = await Promise.all([api.get('/system/schema'), api.get('/system/features')]);
    content.innerHTML = pageHead(t('System'), t('Database schema and runtime configuration'), P('backup') ? `<a class="btn" href="api/backup">${icon('download')}${te('Download backup')}</a>` : '') +
      `<div class="cards">
        <div class="card"><div class="k">${te('Version')}</div><div class="v small-value">${esc(runtime.version)}</div></div>
        <div class="card"><div class="k">${te('Database')}</div><div class="v small-value">${esc(schema.database_backend)}${runtime.database_read_only ? ' (read-only)' : ''}</div></div>
        <div class="card"><div class="k">${te('Schema')}</div><div class="v small-value">${schema.ok ? 'OK' : te('Warnings')}</div></div>
        <div class="card"><div class="k">${te('Password scheme')}</div><div class="v small-value mono">${esc(runtime.password.configured)}</div></div>
      </div><div class="spacer"></div>
      <div class="panel"><div class="panel-head">${te('Schema check')}</div>${schema.warnings.length ? `<div class="codebox panel-margin">${esc(schema.warnings.join('\n'))}</div><p class="muted panel-pad">${te('Run “postfixadmin-rs --init-schema” on the server to create missing tables and columns.')}</p>` : `<div class="empty">${te('The database schema is complete.')}</div>`}</div>
      <div class="spacer"></div>
      <div class="panel"><div class="panel-head">${te('Enabled features')}</div><div class="feature-grid panel-pad">${Object.entries(runtime.features).map(([key, value]) => `<div class="feature"><span class="mono">${esc(key)}</span>${typeof value === 'boolean' ? (value ? '<span class="badge ok">ON</span>' : '<span class="badge off">OFF</span>') : `<span class="badge">${esc(Array.isArray(value) ? value.join(', ') : value)}</span>`}</div>`).join('')}</div></div>`;
  }

  // ------------------------------------------------------------------ DKIM
  async function dkimPage(_args, _q, content) {
    if (isUser()) {
      const data = await api.get('/dkim/records');
      const rows = data.records || [];
      content.innerHTML = pageHead('DKIM', t('DKIM DNS records of your domain (read-only)')) +
        (data.warnings || []).map(message => `<div class="notice warning">${esc(t(message))}</div>`).join('') +
        table([t('Source'), t('Domain'), t('Selector'), t('DNS record'), ''], rows.map((row, index) => `<tr data-row="${index}"><td><span class="badge">${row.source === 'rspamd' ? 'Rspamd' : 'PostfixAdmin'}</span></td><td class="mono">${esc(row.domain)}</td><td>${esc(row.selector)}</td><td class="mono path-cell" title="${esc(row.record)}">${esc(row.record)}</td><td class="actions-cell">${btn('show', t('Show'), 'file-text')}</td></tr>`), { empty: t('No DKIM record is configured for your domain.') });
      bindRows(content, rows, 'data-row', { show: row => textModal(row.name, row.record) });
      return;
    }
    const paEnabled = F('dkim');
    const rspamdEnabled = Boolean(S.runtime?.rspamd_dkim?.enabled);
    const available = [paEnabled ? 'postfixadmin' : null, rspamdEnabled ? 'rspamd' : null].filter(Boolean);
    const configured = S.runtime?.dkim?.default_backend || 'postfixadmin';
    const selected = available.includes(S.cache.dkimBackend) ? S.cache.dkimBackend : (available.includes(configured) ? configured : available[0]);
    S.cache.dkimBackend = selected;
    const tabs = available.length > 1 ? `<div class="backend-tabs">${available.map(backend => `<button class="backend-tab ${selected === backend ? 'active' : ''}" data-backend="${backend}">${icon(backend === 'postfixadmin' ? 'shield-alert' : 'package')}<span>${backend === 'postfixadmin' ? 'PostfixAdmin DKIM' : 'Rspamd DKIM'}</span></button>`).join('')}</div>` : '';
    if (selected === 'postfixadmin') await dkimPostfixAdmin(content, tabs);
    else await dkimRspamd(content, tabs);
    $$('[data-backend]', content).forEach(button => { button.onclick = () => { S.cache.dkimBackend = button.dataset.backend; render(); }; });
  }

  function dkimRecord(row) {
    const body = String(row.public_key || '').split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('-----')).join('');
    const value = /v=DKIM1/i.test(row.public_key || '') ? String(row.public_key).trim() : `v=DKIM1; k=rsa; p=${body}`;
    return `${row.selector}._domainkey.${row.domain_name}. IN TXT "${value.replaceAll('"', '\\"')}"`;
  }

  async function dkimPostfixAdmin(content, tabs) {
    const [keys, signing, domains] = await Promise.all([api.get('/dkim/keys'), api.get('/dkim/signing'), domainsCached()]);
    content.innerHTML = pageHead('DKIM', t('Keys and signing table stored in the PostfixAdmin database (OpenDKIM)'),
      `<button id="addKey" class="btn primary">${icon('plus')}${te('New key')}</button><button id="addSigning" class="btn">${icon('link')}${te('New signing entry')}</button>`) + tabs +
      table([t('Domain'), t('Selector'), t('Description'), t('Public key'), ''], keys.map((row, index) => `<tr data-key="${index}"><td class="mono">${esc(row.domain_name)}</td><td>${esc(row.selector)}</td><td>${esc(row.description)}</td><td class="mono path-cell">${esc((row.public_key || '').slice(0, 60))}…</td><td class="actions-cell">${btn('dns', 'DNS', 'file-text')}${btn('edit', t('Edit'), 'square-pen')}${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`), { head: te('Keys'), empty: t('No DKIM keys.') }) +
      '<div class="spacer"></div>' +
      table([t('Author (domain or address)'), t('Key'), ''], signing.map((row, index) => `<tr data-sign="${index}"><td class="mono">${esc(row.author)}</td><td>${esc(row.domain_name)} / ${esc(row.selector)}</td><td class="actions-cell">${btn('edit', t('Edit'), 'square-pen')}${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`), { head: te('Signing table'), empty: t('No signing entries.') });
    const domainOptions = domains.map(item => [item.domain, item.domain]);
    const keyForm = row => formModal(row ? t('Edit DKIM key') : t('New DKIM key'), [
      { name: 'domain_name', label: t('Domain'), type: 'select', options: domainOptions },
      { name: 'selector', label: t('Selector'), required: true },
      { name: 'description', label: t('Description'), wide: true },
      { name: 'private_key', label: row ? t('New private key (leave empty to keep)') : t('Private key (leave empty to generate)'), type: 'textarea', wide: true },
      { name: 'public_key', label: row ? t('New public key (leave empty to keep)') : t('Public key (leave empty to generate)'), type: 'textarea', wide: true },
    ], { domain_name: row?.domain_name || domainOptions[0]?.[0] || '', selector: row?.selector || 'default', description: row?.description || '' }, async data => {
      const body = { ...data, id: row?.id || null, private_key: data.private_key || null, public_key: data.public_key || null };
      if (row) await api.put(`/dkim/keys/${row.id}`, body); else await api.post('/dkim/keys', body);
      return { message: 'DKIM key saved' };
    });
    const signingForm = row => {
      if (!keys.length) { showToast('Create a DKIM key first.', true); return; }
      formModal(row ? t('Edit signing entry') : t('New signing entry'), [
        { name: 'author', label: t('Author (domain or address)'), required: true },
        { name: 'dkim_id', label: t('Key'), type: 'select', options: keys.map(key => [String(key.id), `${key.domain_name} / ${key.selector}`]) },
      ], { author: row?.author || '', dkim_id: String(row?.dkim_id || keys[0].id) }, async data => {
        const body = { id: row?.id || null, author: data.author, dkim_id: Number(data.dkim_id) };
        if (row) await api.put(`/dkim/signing/${row.id}`, body); else await api.post('/dkim/signing', body);
        return { message: 'Signing entry saved' };
      });
    };
    $('#addKey', content).onclick = () => keyForm(null);
    $('#addSigning', content).onclick = () => signingForm(null);
    bindRows(content, keys, 'data-key', {
      dns: row => textModal(`${row.selector}._domainkey.${row.domain_name}`, dkimRecord(row)),
      edit: row => keyForm(row),
      delete: async row => { if (!await confirmModal(t('Delete DKIM key'), t('Delete the key {d} / {s}?', { d: row.domain_name, s: row.selector }))) return; await api.del(`/dkim/keys/${row.id}`); render(); },
    });
    bindRows(content, signing, 'data-sign', {
      edit: row => signingForm(row),
      delete: async row => { if (!await confirmModal(t('Delete signing entry'), t('Delete the signing entry for {a}?', { a: row.author }))) return; await api.del(`/dkim/signing/${row.id}`); render(); },
    });
  }

  async function dkimRspamd(content, tabs) {
    const status = await api.get('/rspamd-dkim');
    const global = isGlobal();
    const hostActions = global ? `<button id="rConfigure" class="btn">${icon('settings')}${te('Configure maps')}</button><button id="rImport" class="btn">${icon('download')}${te('Import existing configuration')}</button><button id="rTest" class="btn">${icon('check-circle')}${te('Test configuration')}</button>${status.reload_available ? `<button id="rReload" class="btn">${icon('refresh-cw')}${te('Reload Rspamd')}</button>` : ''}` : '';
    content.innerHTML = pageHead('DKIM', t('Signing keys used by Rspamd on this host'),
      (status.can_manage ? `<button id="rGenerate" class="btn primary">${icon('plus')}${te('Generate key')}</button>` : '') + (global ? `<button id="rAdopt" class="btn">${icon('link')}${te('Use existing key')}</button>` : '')) + tabs +
      `<div class="panel panel-pad"><div class="status-line">${status.configured ? `<span class="badge ok">${te('Maps active')}</span>` : `<span class="badge warn">${te('Not configured')}</span>`}<span class="mono">${esc(status.signing_config)}</span></div>
        <p class="muted small">${te('Keys')}: <span class="mono">${esc(status.key_dir)}</span><br>selector_map: <span class="mono">${esc(status.selector_map)}</span><br>path_map: <span class="mono">${esc(status.path_map)}</span></p>
        ${status.legacy_domains?.length ? `<div class="notice warning">${te('Legacy domain blocks found: {d}. Import them so that the maps can manage these domains.', { d: status.legacy_domains.join(', ') })}</div>` : ''}
        <div class="panel-actions">${hostActions}</div></div><div class="spacer"></div>` +
      table([t('Domain'), t('Selector'), t('Private key'), t('File'), 'DNS', ''], status.entries.map((row, index) => `<tr data-row="${index}"><td class="mono">${esc(row.domain)}</td><td>${esc(row.selector)}</td><td class="mono path-cell" title="${esc(row.private_path)}">${esc(row.private_path)}</td><td>${row.private_exists ? '<span class="badge ok">OK</span>' : `<span class="badge warn">${te('missing')}</span>`}</td><td>${row.dns_record ? '<span class="badge ok">TXT</span>' : ''}</td><td class="actions-cell">${row.dns_record ? btn('dns', 'DNS', 'file-text') : ''}${status.can_manage ? btn('unmap', t('Unmap'), 'link') + btn('purge', t('Delete key'), 'trash', 'danger') : ''}</td></tr>`), { empty: t('No Rspamd DKIM keys.') });
    const defaultDomain = (S.me.domains || []).find(item => item !== 'ALL') || '';
    $('#rGenerate', content)?.addEventListener('click', () => formModal(t('Generate DKIM key'), [
      { name: 'domain', label: t('Domain'), required: true },
      { name: 'selector', label: t('Selector'), required: true },
      { name: 'bits', label: t('Key size'), type: 'select', options: [['2048', '2048'], ['3072', '3072'], ['4096', '4096']] },
      { name: 'replace', label: t('Replace an existing mapping'), type: 'checkbox', help: t('Only after the new DNS record has been published.') },
      { name: 'reload', label: t('Reload Rspamd afterwards'), type: 'checkbox' },
    ], { domain: defaultDomain, selector: status.default_selector || 'mail', bits: String(status.key_bits || 2048), reload: true }, async data => {
      const result = await api.post('/rspamd-dkim/generate', { ...data, bits: Number(data.bits) });
      return { reveal: { title: `${result.selector}._domainkey.${result.domain}`, text: result.dns_record, note: t('Publish this DNS record.') } };
    }));
    $('#rAdopt', content)?.addEventListener('click', () => formModal(t('Use existing key'), [
      { name: 'domain', label: t('Domain'), required: true },
      { name: 'selector', label: t('Selector'), required: true },
      { name: 'private_path', label: t('Path of the private key'), required: true, wide: true, placeholder: `${status.key_dir}/example.org/mail.private` },
      { name: 'reload', label: t('Reload Rspamd afterwards'), type: 'checkbox' },
    ], { domain: defaultDomain, selector: status.default_selector || 'mail', reload: true }, async data => { await api.post('/rspamd-dkim/adopt', data); return { message: 'Key mapped' }; }));
    $('#rConfigure', content)?.addEventListener('click', async () => {
      try { await api.post('/rspamd-dkim/configure'); showToast('Rspamd maps configured'); render(); } catch (error) { showToast(error.message, true); }
    });
    $('#rImport', content)?.addEventListener('click', async () => {
      if (!await confirmModal(t('Import Rspamd configuration'), t('Move valid domain { path/selector } blocks into the managed maps? A backup is created and the change is rolled back if the configuration test fails.'), { danger: false, confirmLabel: t('Import') })) return;
      try {
        const result = await api.post('/rspamd-dkim/import-legacy', { reload: true });
        textModal(t('Import result'), [t('Imported: {n}', { n: result.imported.length }), t('Skipped: {n}', { n: result.skipped.length }), result.backup ? `Backup: ${result.backup}` : '', ...result.skipped].filter(Boolean).join('\n'), { copy: false });
        render();
      } catch (error) { showToast(error.message, true); }
    });
    $('#rTest', content)?.addEventListener('click', async () => {
      try { const result = await api.get('/rspamd-dkim/test'); textModal('rspamadm configtest', result.output || 'OK', { copy: false }); } catch (error) { showToast(error.message, true); }
    });
    $('#rReload', content)?.addEventListener('click', async () => {
      try { const result = await api.post('/rspamd-dkim/reload'); showToast(result.reload || 'Rspamd reloaded'); } catch (error) { showToast(error.message, true); }
    });
    bindRows(content, status.entries, 'data-row', {
      dns: row => textModal(`${row.selector}._domainkey.${row.domain}`, row.dns_record),
      unmap: async row => { if (!await confirmModal(t('Unmap key'), t('Remove {d} from the Rspamd maps? The key file stays on disk.', { d: row.domain }), { danger: false, confirmLabel: t('Unmap') })) return; await api.del(`/rspamd-dkim/${enc(row.domain)}`); render(); },
      purge: async row => { if (!await confirmModal(t('Delete key'), t('Remove the mapping and delete the private key {d} / {s} from disk?', { d: row.domain, s: row.selector }))) return; const result = await api.post(`/rspamd-dkim/${enc(row.domain)}/purge`, { reload: true }); if (!result.files_deleted) showToast('Mapping removed. The key file was kept because it may belong to another domain.'); render(); },
    });
  }

  // ------------------------------------------------------------------ Sieve filters
  const sieveQuote = value => String(value ?? '').replaceAll('\\', '\\\\').replaceAll('"', '\\"').replace(/[\r\n]+/g, ' ');

  function mergeSieveRequirements(source, requirements) {
    const found = new Set(requirements || []);
    const without = String(source || '').replace(/^\s*require\s+(?:\[([^\]]*)\]|"([^"]+)")\s*;\s*$/gim, (_line, list, single) => {
      const raw = single ? [`"${single}"`] : String(list || '').split(',');
      for (const item of raw) { const match = item.match(/"([^"]+)"/); if (match) found.add(match[1]); }
      return '';
    }).trim();
    const header = found.size ? `require [${[...found].sort().map(item => `"${sieveQuote(item)}"`).join(', ')}];` : '';
    return `${[header, without].filter(Boolean).join('\n\n').trim()}\n`;
  }

  function buildSieveRule(data) {
    const value = String(data.value || '').trim();
    if (!value) throw new Error(t('Enter a value for the condition'));
    const matchToken = data.match === 'is' ? ':is' : data.match === 'matches' ? ':matches' : ':contains';
    let test;
    if (data.condition === 'from') test = `address ${matchToken} "from" "${sieveQuote(value)}"`;
    else if (data.condition === 'from-domain') test = `address :domain ${matchToken} "from" "${sieveQuote(value)}"`;
    else if (data.condition === 'to') test = `address ${matchToken} ["to", "cc"] "${sieveQuote(value)}"`;
    else if (data.condition === 'subject') test = `header ${matchToken} "subject" "${sieveQuote(value)}"`;
    else {
      const header = String(data.header || '').trim();
      if (!/^[A-Za-z0-9-]+$/.test(header)) throw new Error(t('Enter a valid header name'));
      test = `header ${matchToken} "${sieveQuote(header)}" "${sieveQuote(value)}"`;
    }
    if (data.negate) test = `not ${test}`;
    const target = String(data.target || '').trim();
    const requirements = [];
    let command;
    if (data.action === 'move' || data.action === 'copy') {
      if (!target) throw new Error(t('Enter the target folder'));
      requirements.push('fileinto');
      if (data.action === 'copy') requirements.push('copy');
      command = `fileinto${data.action === 'copy' ? ' :copy' : ''} "${sieveQuote(target)}";`;
    } else if (data.action === 'redirect' || data.action === 'redirect-copy') {
      if (!target.includes('@')) throw new Error(t('Enter the forwarding address'));
      if (data.action === 'redirect-copy') requirements.push('copy');
      command = `redirect${data.action === 'redirect-copy' ? ' :copy' : ''} "${sieveQuote(target)}";`;
    } else if (data.action === 'discard') command = 'discard;';
    else if (data.action === 'mark-read') { requirements.push('imap4flags'); command = 'addflag "\\\\Seen";'; }
    else command = 'keep;';
    const name = String(data.name || '').trim().replace(/[\r\n]+/g, ' ').slice(0, 80) || 'rule';
    return { body: [`# rule: ${name}`, `if ${test} {`, `  ${command}`, ...(data.stop ? ['  stop;'] : []), '}'].join('\n'), requirements };
  }

  async function filtersPage(_args, _q, content) {
    const [status, result] = await Promise.all([api.get('/sieve/status'), api.get('/sieve/scripts')]);
    const scripts = result.scripts || [];
    let selected = S.cache.sieveScript;
    if (!scripts.some(script => script.name === selected)) selected = scripts.find(script => script.active)?.name || scripts[0]?.name || '';
    S.cache.sieveScript = selected;
    const current = selected ? await api.get(`/sieve/scripts/${enc(selected)}`) : { content: '' };
    const activeName = scripts.find(script => script.active)?.name || '';
    const readOnly = Boolean(status.read_only);
    content.innerHTML = pageHead(t('Filters'), t('Server-side mail filters (Sieve)'), readOnly ? '' : `<button id="newScript" class="btn primary">${icon('plus')}${te('New script')}</button>${selected ? `<button id="newRule" class="btn">${icon('filter')}${te('Add rule')}</button>` : ''}`) +
      `<div class="sieve-layout"><div class="panel sieve-list"><div class="panel-head">${te('Scripts')}</div><div class="sieve-list-body">${scripts.length ? scripts.map(script => `<button class="sieve-script ${script.name === selected ? 'selected' : ''}" data-script="${esc(script.name)}"><span>${icon('file-text')}<span class="mono">${esc(script.name)}</span></span>${script.active ? `<span class="badge ok">${te('active')}</span>` : ''}</button>`).join('') : `<div class="empty compact-empty">${te('No scripts yet.')}</div>`}</div>${activeName && !readOnly ? `<div class="sieve-list-foot"><button id="deactivate" class="btn mini">${te('Deactivate all')}</button></div>` : ''}</div>
      <div class="panel sieve-editor-panel">${selected ? `<div class="sieve-editor-head"><strong class="mono">${esc(selected)}</strong><div class="actions"><button id="check" class="btn">${icon('check-circle')}${te('Check')}</button>${readOnly ? '' : `<button id="save" class="btn primary">${icon('check-circle')}${te('Save')}</button>${selected === activeName ? '' : `<button id="activate" class="btn">${icon('filter')}${te('Activate')}</button>`}<button id="rename" class="btn">${icon('square-pen')}${te('Rename')}</button><button id="delete" class="btn danger">${icon('trash')}${te('Delete')}</button>`}</div></div><textarea id="sieveSource" class="sieve-editor" spellcheck="false">${esc(current.content)}</textarea>` : `<div class="empty">${te('Create a script to start filtering your mail.')}</div>`}</div></div>
      <div class="spacer"></div><div class="panel panel-pad"><div class="status-line">${icon('info')}<span>${esc(status.implementation || 'ManageSieve')}</span>${readOnly ? '<span class="badge off">READ ONLY</span>' : ''}</div><div class="sieve-capabilities">${(status.extensions || []).map(item => `<span class="badge">${esc(item)}</span>`).join('')}</div></div>`;
    const source = () => $('#sieveSource', content).value;
    $$('[data-script]', content).forEach(button => { button.onclick = () => { S.cache.sieveScript = button.dataset.script; render(); }; });
    $('#newScript', content)?.addEventListener('click', async () => {
      const name = await promptModal(t('New script'), t('Script name'), 'filters', { submitLabel: t('Create') });
      if (!name) return;
      await api.put(`/sieve/scripts/${enc(name)}`, { content: 'require ["fileinto"];\n\n' });
      S.cache.sieveScript = name;
      render();
    });
    $('#newRule', content)?.addEventListener('click', () => formModal(t('Add rule'), [
      { name: 'name', label: t('Rule name'), required: true, wide: true },
      { name: 'condition', label: t('If'), type: 'select', options: [['from', t('Sender')], ['from-domain', t('Sender domain')], ['to', t('Recipient (To/Cc)')], ['subject', t('Subject')], ['header', t('Other header')]] },
      { name: 'match', label: t('Match'), type: 'select', options: [['contains', t('contains')], ['is', t('is exactly')], ['matches', t('matches (wildcards)')]] },
      { name: 'value', label: t('Value'), required: true, wide: true },
      { name: 'header', label: t('Header name (for “Other header”)'), placeholder: 'X-Spam-Flag', wide: true },
      { name: 'negate', label: t('Negate the condition'), type: 'checkbox' },
      { name: 'action', label: t('Then'), type: 'select', options: [['move', t('Move to folder')], ['copy', t('Copy to folder')], ['redirect', t('Redirect to')], ['redirect-copy', t('Send a copy to')], ['discard', t('Discard')], ['mark-read', t('Mark as read')], ['keep', t('Keep in inbox')]] },
      { name: 'target', label: t('Folder or address'), placeholder: 'Junk', wide: true },
      { name: 'stop', label: t('Stop processing further rules'), type: 'checkbox' },
    ], { condition: 'from', match: 'contains', action: 'move', target: 'Junk', stop: true }, async data => {
      const rule = buildSieveRule(data);
      const editor = $('#sieveSource', content);
      const existing = editor.value.trim();
      editor.value = mergeSieveRequirements(`${existing}${existing ? '\n\n' : ''}${rule.body}\n`, rule.requirements);
      return { refresh: false, message: 'Rule added – check and save the script' };
    }));
    $('#check', content)?.addEventListener('click', async () => {
      const check = await api.post('/sieve/check', { content: source() });
      showToast(check.valid ? (check.warning || t('The script is valid')) : (check.error || t('The script contains an error')), !check.valid);
    });
    $('#save', content)?.addEventListener('click', async () => {
      const check = await api.post('/sieve/check', { content: source() });
      if (!check.valid) { showToast(check.error || t('The script contains an error'), true); return; }
      const saved = await api.put(`/sieve/scripts/${enc(selected)}`, { content: source() });
      showToast(saved.warning || t('Script saved'));
    });
    $('#activate', content)?.addEventListener('click', async () => { await api.post(`/sieve/scripts/${enc(selected)}/activate`); render(); });
    $('#deactivate', content)?.addEventListener('click', async () => { await api.post('/sieve/deactivate'); render(); });
    $('#rename', content)?.addEventListener('click', async () => {
      const next = await promptModal(t('Rename script'), t('New name'), selected, { submitLabel: t('Rename') });
      if (!next || next === selected) return;
      await api.post(`/sieve/scripts/${enc(selected)}/rename`, { new_name: next });
      S.cache.sieveScript = next;
      render();
    });
    $('#delete', content)?.addEventListener('click', async () => {
      if (!await confirmModal(t('Delete script'), t('Delete the script {s}?', { s: selected }))) return;
      await api.del(`/sieve/scripts/${enc(selected)}`);
      S.cache.sieveScript = '';
      render();
    });
  }

  // ------------------------------------------------------------------ routes
  const sieveOn = () => Boolean(S.runtime?.sieve?.enabled);
  const dkimOn = () => F('dkim') || Boolean(S.runtime?.rspamd_dkim?.enabled);
  const defs = [
    ['overview', 'Overview', 'Management', 'inbox', () => isAdmin(), overview],
    ['domains', 'Domains', 'Management', 'folder', () => isAdmin(), domainsPage],
    ['virtual', 'Virtual list', 'Management', 'mail', () => isAdmin(), virtualPage, () => href(['virtual', S.cache.lastDomain || ''])],
    ['admins', 'Administrators', 'Management', 'user-round', () => P('manage_admins'), adminsPage],
    ['fetchmail', 'Fetchmail', 'Services', 'download', () => isAdmin() && F('fetchmail'), fetchmailPage],
    ['vacation', 'Auto-reply', 'Services', 'calendar-days', () => (isAdmin() ? P('edit_vacation') : P('edit_own_vacation')), vacationPage],
    ['dkim', 'DKIM', 'Services', 'shield-alert', () => (isAdmin() ? dkimOn() : dkimOn() && Boolean(S.runtime?.dkim?.user_read_only)), dkimPage],
    ['sendmail', 'Send mail', 'Services', 'send', () => P('sendmail'), mailPage],
    ['logs', 'Log', 'Services', 'file-text', () => isAdmin() && F('logging'), logsPage],
    ['security', 'Security', 'Account', 'settings', () => true, securityPage],
    ['system', 'System', 'Account', 'package', () => isGlobal(), systemPage],
  ];
  const userDefs = [
    ['overview', 'My mailbox', 'Mailbox', 'inbox', () => isUser(), overview],
    ['forwarding', 'Forwarding', 'Mailbox', 'forward', () => isUser() && P('edit_own_forwarding'), forwardingPage],
    ['filters', 'Filters', 'Mailbox', 'filter', () => isUser() && sieveOn(), filtersPage],
  ];
  const routeTable = [];
  for (const [name, label, group, iconName, visible, renderFn, hrefFn] of [...userDefs, ...defs]) {
    routeTable.push({ name, label, group, icon: iconName, visible, render: renderFn, href: hrefFn });
  }
  routeTable.push({ name: 'search', visible: () => isAdmin(), render: searchPage });
  window.UI.setRoutes(routeTable);

  // keep a reference for debugging in the console
  window.PAGES = {
    overview, domainsPage, virtualPage, searchPage, mailboxForm, aliasForm, forwardingForm, aliasDomainForm, domainForm,
    domainsCached, invalidateDomains, bindRows, btn, motd, lines, fmtDate, mbFromBytes, F, P, D, isAdmin, isUser,
  };
})();
