/* Virtual list of one domain (alias domains, aliases, mailboxes) and the mailbox user's own page. */
(() => {
  'use strict';
  const { S, $, $$, api, esc, enc, icon, t, te, showToast, pageHead, table, toggle, pager, formModal, confirmModal, navigate, href, render, renderSoon } = window.UI;
  const {
    deleteDomain, mailboxForm, aliasForm, forwardingForm, aliasDomainForm, domainForm, domainsCached, invalidateDomains,
    bindRows, btn, statusBadges, motd, fmtDate, mbFromBytes, F, P, D, isGlobal,
  } = window.PAGES;

  const number = value => Number(value).toLocaleString(S.language, { maximumFractionDigits: 1 });
  const size = mb => (Math.abs(mb) >= 1024 ? `${number(mb / 1024)} GB` : `${number(mb)} MB`);
  const ofLimit = (label, used, limit, format = number) => {
    if (Number(limit) < 0) return `${label}: ${t('disabled')}`;
    return `${label}: ${Number(limit) > 0 ? t('{n} of {m}', { n: format(used), m: format(limit) }) : format(used)}`;
  };
  const bar = (used, limit) => {
    const pct = Math.max(0, Math.min(100, Math.round((used / limit) * 100)));
    const level = pct >= Number(D('quota_level_high_pct') ?? 90) ? 'high' : (pct >= Number(D('quota_level_med_pct') ?? 55) ? 'medium' : '');
    return `<progress class="progress-track ${level}" max="100" value="${pct}" aria-label="${pct}%"></progress>`;
  };

  // ------------------------------------------------------------------ one domain
  const address = value => {
    const at = value.lastIndexOf('@');
    return `<span class="addr">${esc(value.slice(0, at))}<span class="at">${esc(value.slice(at))}</span></span>`;
  };
  /** Targets, with the domain set apart only when it is the one on screen. */
  const goto = (list, domain) => list.map(item => `<div>${item.endsWith(`@${domain}`) ? address(item) : esc(item)}</div>`).join('');
  const day = value => `<span title="${esc(fmtDate(value))}">${esc(fmtDate(value).slice(0, 10))}</span>`;

  function mailboxQuota(row) {
    const limit = Number(row.quota_mb);
    const used = row.used_quota_bytes == null ? null : mbFromBytes(row.used_quota_bytes);
    const cap = limit < 0 ? t('disabled') : size(limit);
    if (used == null) return limit === 0 ? '' : `<span>${esc(cap)}</span>`;
    if (limit <= 0) return `<span>${esc(size(used))}</span>`;
    return `<span>${esc(`${size(used)} / ${cap}`)}</span>${bar(used, limit)}`;
  }

  async function virtualPage(args, query, content) {
    const domains = await domainsCached();
    if (!domains.length) {
      content.innerHTML = `${pageHead(t('Virtual list'))}<div class="empty">${te(isGlobal() ? 'No domains yet.' : 'No domains are assigned to you.')}</div>`;
      return;
    }
    const name = args[0] || S.cache.lastDomain || domains[0].domain;
    const domain = domains.find(row => row.domain === name);
    if (!domain) { navigate(['virtual', domains[0].domain], null, true); return; }
    S.cache.lastDomain = domain.domain;

    const q = String(query.q || '').trim();
    const mp = Number(query.mp || 1);
    const ap = Number(query.ap || 1);
    const status = String(query.status || '');
    const params = new URLSearchParams({ domain: domain.domain, page_size: String(Math.max(100, Number(D('page_size') || 0))) });
    if (q) params.set('q', q);
    const [mailboxes, aliases, aliasDomains] = await Promise.all([
      api.get(`/mailboxes?${params}&page=${mp}`),
      api.get(`/aliases?${params}&page=${ap}${status ? `&status=${enc(status)}` : ''}`),
      F('alias_domain') ? api.get(`/alias-domains?domain=${enc(domain.domain)}`) : Promise.resolve([]),
    ]);
    const go = changes => navigate(['virtual', domain.domain], { q, mp, ap, status, ...changes }, true);
    const quota = F('quota');

    const meter = (label, used, limit, format, key) => {
      const body = `<span>${esc(ofLimit(label, used, limit, format))}</span>${Number(limit) > 0 ? bar(used, limit) : ''}`;
      return key ? `<button class="meter" data-jump="${key}">${body}</button>` : `<span class="meter">${body}</span>`;
    };
    const meters = [meter(t('Mailboxes'), domain.mailbox_count, domain.mailboxes, number, 'mb'), meter(t('Aliases'), domain.alias_count, domain.aliases, number, 'alias')];
    if (quota && F('domain_quota')) meters.push(meter(t('Allocated'), domain.quota_allocated_mb, domain.quota, size));
    const facts = [];
    if (domain.dns_active != null) facts.push(t(domain.dns_active ? 'DNS is correct' : 'DNS check failed'));
    if (!domain.active) facts.push(t('The domain is disabled'));
    if (domain.backupmx) facts.push(t('Backup MX'));
    const canAddAliasDomain = F('alias_domain') && !aliasDomains.some(row => row.alias_domain === domain.domain);
    const lead = `<div class="lead meters">${meters.join('')}${domain.description ? `<span>${esc(domain.description)}</span>` : ''}${facts.map(item => `<span>${esc(item)}</span>`).join('')}<span class="lead-links">
      ${P('manage_domains') ? `<button class="link" id="domainSettings">${te('Domain settings')}</button>` : ''}
      ${canAddAliasDomain ? `<button class="link" id="addAliasDomain">${te('Add alias domain')}</button>` : ''}
      ${P('manage_domains') ? `<button class="link danger" id="deleteDomain">${te('Delete domain')}</button>` : ''}</span></div>`;

    const domainLink = other => (other === domain.domain ? esc(other) : `<a href="${href(['virtual', other])}">${esc(other)}</a>`);
    const aliasDomainTable = !aliasDomains.length ? '' : table(
      [t('Alias domain'), t('Target domain'), t('Description'), t('Modified'), t('Active'), ''],
      aliasDomains.map((row, index) => `<tr data-ad="${index}"><td class="c-addr">${domainLink(row.alias_domain)}</td><td class="c-goto">${domainLink(row.target_domain)}</td><td class="c-more">${esc(row.description)}</td><td class="c-more muted">${day(row.modified)}</td><td class="c-active">${toggle(row.active, 'data-act="active"')}</td><td class="actions-cell">${btn('edit', t('Edit'), 'square-pen')}${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`),
      { head: te('Alias domains'), class: 'list' });

    const option = (value, label) => `<option value="${value}" ${status === value ? 'selected' : ''}>${te(label)}</option>`;
    const aliasHead = `<span>${te('Aliases')} <span class="muted">${aliases.total}</span></span><div class="actions"><select id="aliasStatus" class="compact-select" aria-label="${te('Show')}">${option('', 'All')}${option('active', 'Active')}${option('inactive', 'Inactive')}</select>${aliases.items.some(row => !row.active) ? `<button class="btn mini" id="deleteInactive">${te('Delete inactive')}</button>` : ''}<button class="btn mini primary" id="addAlias">${icon('plus')}${te('Add alias')}</button></div>`;
    const aliasTable = table(
      [t('Alias'), t('To'), t('Description'), ...(F('show_status') ? [t('Status')] : []), t('Modified'), t('Active'), ''],
      aliases.items.map((row, index) => `<tr data-alias="${index}" class="${row.active ? '' : 'inactive'}"><td class="c-addr">${row.catch_all ? `<span class="addr">*<span class="at">@${esc(row.domain)}</span></span> <span class="badge">${te('catch-all')}</span>` : address(row.address)}${row.technical ? ` <span class="badge" title="${te('Default alias')}">${te('system')}</span>` : ''}</td><td class="c-goto">${goto(row.goto, domain.domain)}</td><td class="c-more">${esc(row.description)}</td>${F('show_status') ? `<td class="c-status">${statusBadges(row.status)}</td>` : ''}<td class="c-more muted">${day(row.modified)}</td><td class="c-active">${toggle(row.active, 'data-act="active"', row.can_edit)}</td><td class="actions-cell">${row.can_edit ? btn('edit', t('Edit'), 'square-pen') : ''}${row.can_delete ? btn('delete', t('Delete'), 'trash', 'danger') : ''}</td></tr>`),
      { head: aliasHead, class: 'list list-alias', empty: t(q || status ? 'No aliases match the search.' : 'This domain has no aliases.'), foot: pager(aliases.total, aliases.page, aliases.page_size, 'data-ap') });

    const expiry = F('password_expiration');
    const mailboxTable = table(
      [t('E-mail address'), t('Name'), ...(quota ? [t('Quota')] : []), t('Forwarding'), ...(F('vacation') ? [t('Auto-reply')] : []), ...(expiry ? [t('Password expires')] : []), t('Modified'), t('Active'), ''],
      mailboxes.items.map((row, index) => `<tr data-mb="${index}" class="${row.active ? '' : 'inactive'}"><td class="c-addr">${address(row.username)}${row.smtp_active === false ? ` <span class="badge">${te('Cannot send')}</span>` : ''}${row.totp_enabled ? ` <span class="badge" title="${te('Two-factor authentication enabled')}">2FA</span>` : ''}</td>
        <td class="c-name">${esc(row.name)}</td>
        ${quota ? `<td class="c-quota">${mailboxQuota(row)}</td>` : ''}
        <td class="c-goto">${row.forward_to.length && !row.deliver_to_mailbox ? `<span class="badge warn">${te('forward only')}</span>` : ''}${goto(row.forward_to, domain.domain)}</td>
        ${F('vacation') ? `<td class="c-status">${row.vacation_active ? `<span class="badge info">${te('Auto-reply')}</span>` : ''}</td>` : ''}
        ${expiry ? `<td class="${row.password_expired ? 'c-status' : 'c-more'}">${row.password_expired ? `<span class="badge warn">${te('Password expired')}</span>` : esc(row.password_expiry && !row.password_expiry.startsWith('9999') ? fmtDate(row.password_expiry) : t('Never'))}</td>` : ''}
        <td class="c-more muted">${day(row.modified)}</td>
        <td class="c-active">${toggle(row.active, 'data-act="active"')}</td>
        <td class="actions-cell">${btn('edit', t('Edit'), 'square-pen')}${P('edit_mailbox_forwarding') ? btn('forward', t('Forwarding'), 'forward') : ''}${P('edit_vacation') ? btn('vacation', t('Auto-reply'), 'calendar-days') : ''}${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`),
      { head: `<span>${te('Mailboxes')} <span class="muted">${mailboxes.total}</span></span><button class="btn mini primary" id="addMailbox">${icon('plus')}${te('Add mailbox')}</button>`, class: 'list list-mb', empty: t(q ? 'No mailboxes match the search.' : 'This domain has no mailboxes.'), foot: pager(mailboxes.total, mailboxes.page, mailboxes.page_size, 'data-mp') });

    const picker = `<select id="domainSelect" class="compact-select" aria-label="${te('Domain')}">${domains.map(row => `<option ${row.domain === domain.domain ? 'selected' : ''}>${esc(row.domain)}</option>`).join('')}</select>`;
    content.innerHTML = pageHead(domain.domain, '', `${picker}<form id="vsearch" role="search"><input type="search" name="q" aria-label="${te('Search in this domain…')}" placeholder="${te('Search in this domain…')}" value="${esc(q)}"></form>`)
      + lead + aliasDomainTable + aliasTable + mailboxTable;

    const run = action => async () => { try { await action(); } catch (error) { showToast(error.message, true); } };
    $('#domainSelect', content).onchange = event => navigate(['virtual', event.target.value]);
    const search = $('#vsearch', content);
    search.onsubmit = event => { event.preventDefault(); go({ q: search.q.value.trim(), mp: 1, ap: 1 }); };
    search.q.addEventListener('search', () => { if (!search.q.value && q) go({ q: '', mp: 1, ap: 1 }); });
    $$('[data-jump]', content).forEach(button => { button.onclick = () => $(`.list-${button.dataset.jump}`, content).scrollIntoView(); });
    $('#aliasStatus', content).onchange = event => go({ status: event.target.value, ap: 1 });
    $$('[data-ap]', content).forEach(button => { button.onclick = () => go({ ap: Number(button.dataset.ap) }); });
    $$('[data-mp]', content).forEach(button => { button.onclick = () => go({ mp: Number(button.dataset.mp) }); });
    $('#addMailbox', content).onclick = () => mailboxForm(domain.domain);
    $('#addAlias', content).onclick = () => aliasForm(domain.domain);
    $('#domainSettings', content)?.addEventListener('click', () => domainForm(domain));
    $('#addAliasDomain', content)?.addEventListener('click', () => aliasDomainForm(domain.domain, null, domains));
    $('#deleteDomain', content)?.addEventListener('click', run(async () => {
      if (!await deleteDomain(domain.domain)) return;
      delete S.cache.lastDomain;
      navigate('domains');
    }));
    $('#deleteInactive', content)?.addEventListener('click', run(async () => {
      if (!await confirmModal(t('Delete inactive aliases'), t('Delete all inactive aliases of {domain}? Mailbox aliases and protected aliases are skipped.', { domain: domain.domain }))) return;
      const result = await api.post(`/aliases/delete-inactive/${enc(domain.domain)}`);
      showToast(t('Deleted: {d}, skipped: {s}', { d: result.deleted, s: result.skipped }));
      invalidateDomains();
      render();
    }));
    bindRows(content, aliasDomains, 'data-ad', {
      edit: row => aliasDomainForm(domain.domain, row, domains),
      active: async row => { await api.post(`/alias-domains/${enc(row.alias_domain)}/active`, { active: !row.active }); renderSoon(); },
      delete: async row => {
        if (!await confirmModal(t('Delete alias domain'), t('Delete the alias domain {a} → {b}?', { a: row.alias_domain, b: row.target_domain }))) return;
        await api.del(`/alias-domains/${enc(row.alias_domain)}`);
        render();
      },
    });
    bindRows(content, aliases.items, 'data-alias', {
      edit: row => aliasForm(domain.domain, row),
      active: async row => { await api.post(`/aliases/${enc(row.address)}/active`, { active: !row.active }); renderSoon(); },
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
      active: async row => { await api.post(`/mailboxes/${enc(row.username)}/active`, { active: !row.active }); renderSoon(); },
      delete: async row => {
        if (!await confirmModal(t('Delete mailbox'), t('Delete the mailbox {m}? Its alias, auto-reply, fetchmail entries and quota data are removed as well. Mail files on the server are only removed by a configured deletion hook.', { m: row.username }))) return;
        await api.del(`/mailboxes/${enc(row.username)}`);
        invalidateDomains();
        showToast('Mailbox deleted');
        render();
      },
    });
  }

  // ------------------------------------------------------------------ mailbox user
  async function ownMailbox(_args, _query, content) {
    const me = await api.get(`/mailboxes/${enc(S.me.username)}`);
    const used = me.used_quota_bytes == null ? null : mbFromBytes(me.used_quota_bytes);
    const limit = Number(me.quota_mb);
    const targets = me.forward_to.join(', ');
    const line = (title, text, action = '') => `<section><h2>${esc(title)}</h2><p>${esc(text)}</p><div>${action}</div></section>`;
    const go = (path, label) => `<a href="${href(path)}">${te(label)}</a>`;
    let forwarding = t('Mail stays in the mailbox.');
    if (targets) forwarding = me.deliver_to_mailbox ? t('Mail stays in the mailbox and a copy goes to {list}.', { list: targets }) : t('All mail goes to {list}. Nothing stays in the mailbox.', { list: targets });
    const quota = limit > 0 && used != null
      ? `<div class="own-quota"><span>${te('Used: {n} of {m}', { n: size(used), m: size(limit) })}</span>${bar(used, limit)}</div>`
      : (used != null ? `<p class="lead">${te('Used: {n}', { n: size(used) })}</p>` : '');
    const expiry = F('password_expiration') && me.password_expiry && !me.password_expiry.startsWith('9999') ? t('Expires: {date}.', { date: fmtDate(me.password_expiry) }) : '';
    content.innerHTML = `<div class="own">${motd()}${pageHead(me.username)}${quota}
      ${line(t('Name'), me.name || t('Not set'), P('edit_own_name') ? `<button class="link" id="editName">${te('Change name')}</button>` : '')}
      ${line(t('Forwarding'), forwarding, P('edit_own_forwarding') ? go('forwarding', 'Change addresses') : '')}
      ${P('edit_own_vacation') ? line(t('Auto-reply'), t(me.vacation_active ? 'On' : 'Off'), go('vacation', me.vacation_active ? 'Change or turn off' : 'Turn on for your absence')) : ''}
      ${S.runtime?.sieve?.enabled ? line(t('Filters'), t('Rules that sort incoming mail.'), go('filters', 'Open filters')) : ''}
      ${line(t('Password'), [expiry, me.email_other ? t('Recovery address: {a}.', { a: me.email_other }) : t('No recovery address.')].filter(Boolean).join(' '), go('security', 'Change password'))}
      ${F('totp') ? line(t('Two-factor authentication'), t(me.totp_enabled ? 'On. Signing in needs a code from your phone.' : 'Off. The password alone is enough to open this account.'), go('security', me.totp_enabled ? 'Settings' : 'Turn on')) : ''}
    </div>`;
    $('#editName', content)?.addEventListener('click', () => formModal(t('Change name'), [{ name: 'name', label: t('Name'), maxlength: 255 }], { name: me.name }, async data => {
      await api.put('/account/name', { name: data.name });
      return { message: 'Name changed' };
    }));
  }

  window.VIRTUAL = { ownMailbox, virtualPage };
})();
