/* Main views: every address of a domain on one list, with the place its mail goes to. */
(() => {
  'use strict';
  const { S, $, $$, h, api, esc, enc, t, te, showToast, pageHead, table, pager, formModal, confirmModal, navigate, href, render } = window.UI;
  const {
    deleteDomain, mailboxForm, aliasForm, forwardingForm, aliasDomainForm, domainForm, domainsCached, invalidateDomains,
    bindRows, btn, motd, fmtDate, mbFromBytes, F, P, D,
  } = window.PAGES;

  const number = value => Number(value).toLocaleString(S.language, { maximumFractionDigits: 1 });
  const size = mb => (Math.abs(mb) >= 1024 ? `${number(mb / 1024)} GB` : `${number(mb)} MB`);
  const ofLimit = (label, used, limit, format = number) => {
    if (Number(limit) < 0) return `${label}: ${t('disabled')}`;
    return `${label}: ${Number(limit) > 0 ? t('{n} of {m}', { n: format(used), m: format(limit) }) : format(used)}`;
  };
  const bar = (used, limit) => {
    const pct = Math.max(0, Math.min(100, Math.round((used / limit) * 100)));
    const high = pct >= Number(D('quota_level_high_pct') ?? 90);
    return `<progress class="progress-track ${high ? 'high' : ''}" max="100" value="${pct}" aria-label="${pct}%"></progress>`;
  };

  // ------------------------------------------------------------------ rows
  function mailboxItem(row, domain) {
    const local = address => (address.endsWith(`@${domain}`) ? address.slice(0, -domain.length - 1) : address);
    const used = row.used_quota_bytes == null ? null : mbFromBytes(row.used_quota_bytes);
    const limit = Number(row.quota_mb);
    const targets = row.forward_to.map(local).join(', ');
    let goes = t('own mailbox');
    const plain = !targets;
    if (targets) goes = row.deliver_to_mailbox ? t('own mailbox and {list}', { list: targets }) : targets;
    const problems = [];
    if (limit > 0 && used != null && (used / limit) * 100 >= Number(D('quota_level_high_pct') ?? 90)) problems.push(t('Almost full'));
    if (row.password_expired) problems.push(t('Password expired'));
    const notes = [];
    if (!row.active) notes.push(t('Disabled'));
    if (row.smtp_active === false) notes.push(t('Cannot send'));
    if (row.vacation_active) notes.push(t('Auto-reply'));
    let usage = '';
    if (F('quota')) {
      if (limit > 0 && used != null) usage = `<span>${esc(t('{n} of {m}', { n: size(used), m: size(limit) }))}</span>${bar(used, limit)}`;
      else if (limit > 0) usage = `<span>${esc(t('limit {m}', { m: size(limit) }))}</span>`;
      else if (used != null) usage = `<span>${esc(size(used))}</span>`;
    }
    return {
      kind: 'mb', row, name: row.local_part || local(row.username), address: row.username, person: row.name, type: t('Mailbox'), goes, plain, usage,
      problems, notes, editable: true, text: `${row.username} ${row.name} ${row.forward_to.join(' ')}`.toLowerCase(),
    };
  }

  function aliasItem(row, domain) {
    const local = address => (address.endsWith(`@${domain}`) ? address.slice(0, -domain.length - 1) : address);
    return {
      kind: 'al', row, name: row.catch_all ? t('all other addresses') : local(row.address), address: row.address, person: row.description,
      type: row.catch_all ? t('Catch-all') : t('Alias'), goes: row.goto.map(local).join(', '), usage: '',
      problems: (row.status || []).includes('undeliverable') ? [t('Target does not exist')] : [],
      notes: [row.active ? '' : t('Disabled'), row.technical ? t('system') : ''].filter(Boolean), editable: row.can_edit, last: row.catch_all,
      text: `${row.address} ${row.description} ${row.goto.join(' ')}`.toLowerCase(),
    };
  }

  function domainIndex(domains, current) {
    const index = $('#index');
    if (!index) return;
    index.innerHTML = `<div class="index-head"><strong>${te('Domains')} (${domains.length})</strong>${P('manage_domains') ? `<button class="link" id="indexAdd">${te('Add')}</button>` : ''}</div>
      ${domains.length > 12 ? `<input id="indexFilter" type="search" aria-label="${te('Filter domains')}" placeholder="${te('Filter…')}">` : ''}
      <nav aria-label="${te('Domains')}">${domains.map(row => {
        const note = !row.active ? t('disabled') : (row.dns_active === false ? t('DNS error') : '');
        return `<a href="${href(['virtual', row.domain])}" data-domain="${esc(row.domain)}" ${row.domain === current ? 'aria-current="page"' : ''}><strong>${esc(row.domain)}</strong><span class="${row.active && row.dns_active === false ? 'problem' : ''}"><span class="sr-only">${te('Mailboxes')}: </span>${note ? `${esc(note)} ` : ''}${row.mailbox_count}</span></a>`;
      }).join('')}</nav>`;
    $('#indexAdd', index)?.addEventListener('click', () => domainForm());
    $('#indexFilter', index)?.addEventListener('input', event => {
      const q = event.target.value.trim().toLowerCase();
      $$('a[data-domain]', index).forEach(link => { link.hidden = Boolean(q) && !link.dataset.domain.includes(q); });
    });
    $('[aria-current]', index)?.scrollIntoView({ block: 'nearest' });
  }

  // ------------------------------------------------------------------ one domain
  async function domainRegister(args, query, content) {
    const domains = await domainsCached();
    if (!domains.length) { navigate('domains', null, true); return; }
    const name = args[0] || S.cache.lastDomain || domains[0].domain;
    const domain = domains.find(row => row.domain === name);
    if (!domain) { navigate(['virtual', domains[0].domain], null, true); return; }
    S.cache.lastDomain = domain.domain;
    domainIndex(domains, domain.domain);

    const [mailboxes, aliases, aliasDomains] = await Promise.all([
      api.get(`/mailboxes?domain=${enc(domain.domain)}&page_size=0`),
      api.get(`/aliases?domain=${enc(domain.domain)}&page_size=0`),
      F('alias_domain') ? api.get(`/alias-domains?domain=${enc(domain.domain)}`) : Promise.resolve([]),
    ]);
    const all = [
      ...mailboxes.items.map(row => mailboxItem(row, domain.domain)),
      ...aliases.items.map(row => aliasItem(row, domain.domain)),
    ].sort((a, b) => Number(Boolean(a.last)) - Number(Boolean(b.last)) || a.name.localeCompare(b.name, S.language));
    const kinds = {
      '': [t('All'), () => true],
      mb: [t('Mailboxes'), item => item.kind === 'mb'],
      al: [t('Aliases'), item => item.kind === 'al'],
      warn: [t('Need attention'), item => item.problems.length > 0],
    };
    const kind = kinds[query.kind] ? query.kind : '';
    const q = String(query.q || '').trim();
    const found = all.filter(item => kinds[kind][1](item) && (!q || item.text.includes(q.toLowerCase())));
    const pageSize = Math.max(100, Number(D('page_size') || 0));
    const page = Math.min(Math.max(1, Number(query.page || 1)), Math.max(1, Math.ceil(found.length / pageSize)));
    const shown = found.slice((page - 1) * pageSize, page * pageSize);
    const go = changes => navigate(['virtual', domain.domain], { kind, q, page: '', ...changes }, true);

    const facts = [ofLimit(t('Mailboxes'), domain.mailbox_count, domain.mailboxes), ofLimit(t('Aliases'), domain.alias_count, domain.aliases)];
    if (F('quota') && F('domain_quota')) facts.push(ofLimit(t('Allocated'), domain.quota_allocated_mb, domain.quota, size));
    if (domain.dns_active != null) facts.push(t(domain.dns_active ? 'DNS is correct' : 'DNS check failed'));
    if (!domain.active) facts.push(t('The domain is disabled'));
    if (domain.backupmx) facts.push(t('Backup MX'));
    const link = other => `<a href="${href(['virtual', other])}">${esc(other)}</a>`;
    const incoming = aliasDomains.filter(row => row.target_domain === domain.domain && row.active).map(row => link(row.alias_domain));
    const outgoing = aliasDomains.find(row => row.alias_domain === domain.domain && row.active);

    content.innerHTML = `${pageHead(domain.domain, '', `<button class="btn" id="addAlias">${te('Add alias')}</button><button class="btn primary" id="addMailbox">${te('Add mailbox')}</button>`)}
      <p class="lead">${domain.description ? `${esc(domain.description)}. ` : ''}${esc(facts.join('. '))}.${incoming.length ? ` ${te('Also receives all mail for')} ${incoming.join(', ')}.` : ''}${outgoing ? ` ${te('All its mail goes to')} ${link(outgoing.target_domain)}.` : ''}
        ${P('manage_domains') ? `<button class="link" id="domainSettings">${te('Domain settings')}</button>` : ''}</p>
      <div class="filters"><div class="tabs" role="group" aria-label="${te('Show')}">${Object.entries(kinds).map(([key, [label, test]]) => `<button data-kind="${key}" aria-pressed="${key === kind}">${esc(label)} ${all.filter(test).length}</button>`).join('')}</div>
        <form id="vsearch" role="search"><label for="regSearch">${te('Search')}</label><input id="regSearch" name="q" type="search" placeholder="${te('Search in this domain…')}" value="${esc(q)}"></form></div>
      <table class="register"><thead><tr><th scope="col">${te('Address')}</th><th scope="col">${te('Type')}</th><th scope="col">${te('Where the mail goes')}</th><th scope="col">${te('Usage')}</th><th scope="col">${te('Notes')}</th><th scope="col"><span class="sr-only">${te('Edit')}</span></th></tr></thead>
      <tbody>${shown.map((item, index) => `<tr data-item="${index}" class="${item.kind} ${item.row.active ? '' : 'inactive'}"><th scope="row"><span class="address">${esc(item.name)}</span>${item.person ? `<span class="person">${esc(item.person)}</span>` : ''}</th><td class="type">${esc(item.type)}</td><td class="goes ${item.plain ? 'plain' : ''}">${esc(item.goes)}</td><td class="usage">${item.usage}</td><td class="notes">${item.problems.map(text => `<strong class="problem">${esc(text)}</strong>`).join('')}${item.notes.map(text => `<span>${esc(text)}</span>`).join('')}</td><td class="edit">${item.editable ? `<button class="link" data-edit aria-label="${te('Edit')} ${esc(item.address)}">${te('Edit')}</button>` : ''}</td></tr>`).join('') || `<tr><td colspan="6" class="empty-cell">${te(q || kind ? 'Nothing matches.' : 'This domain has no addresses yet.')}</td></tr>`}</tbody></table>
      ${pager(found.length, page, pageSize)}
      <div class="domain-tools">${F('alias_domain') && !outgoing ? `<button class="link" id="addAliasDomain">${te('Add alias domain')}</button>` : ''}${aliases.items.some(row => !row.active) ? `<button class="link" id="deleteInactive">${te('Delete inactive aliases')}</button>` : ''}${P('manage_domains') ? `<button class="link danger" id="deleteDomain">${te('Delete domain')}</button>` : ''}</div>
      ${aliasDomains.length ? table([t('Alias domain'), t('Target domain'), t('Description'), t('Active'), ''], aliasDomains.map((row, index) => `<tr data-ad="${index}"><td>${esc(row.alias_domain)}</td><td>${esc(row.target_domain)}</td><td>${esc(row.description)}</td><td>${te(row.active ? 'Yes' : 'No')}</td><td class="actions-cell">${btn('edit', t('Edit'), 'square-pen')}${btn('delete', t('Delete'), 'trash', 'danger')}</td></tr>`), { head: te('Alias domains') }) : ''}`;

    $('#addMailbox', content).onclick = () => mailboxForm(domain.domain);
    $('#addAlias', content).onclick = () => aliasForm(domain.domain);
    $('#domainSettings', content)?.addEventListener('click', () => domainForm(domain));
    $('#addAliasDomain', content)?.addEventListener('click', () => aliasDomainForm(domain.domain, null, domains));
    $('#deleteInactive', content)?.addEventListener('click', async () => {
      if (!await confirmModal(t('Delete inactive aliases'), t('Delete all inactive aliases of {domain}? Mailbox aliases and protected aliases are skipped.', { domain: domain.domain }))) return;
      try {
        const result = await api.post(`/aliases/delete-inactive/${enc(domain.domain)}`);
        showToast(t('Deleted: {d}, skipped: {s}', { d: result.deleted, s: result.skipped }));
        invalidateDomains();
        render();
      } catch (error) { showToast(error.message, true); }
    });
    $('#deleteDomain', content)?.addEventListener('click', async () => {
      try {
        if (!await deleteDomain(domain.domain)) return;
        delete S.cache.lastDomain;
        navigate('domains');
      } catch (error) { showToast(error.message, true); }
    });
    $$('[data-kind]', content).forEach(button => { button.onclick = () => go({ kind: button.dataset.kind }); });
    $$('[data-page]', content).forEach(button => { button.onclick = () => go({ page: button.dataset.page }); });
    $('#vsearch', content).onsubmit = event => { event.preventDefault(); go({ q: new FormData(event.target).get('q').trim() }); };
    $('#regSearch', content).addEventListener('search', event => { if (!event.target.value && q) go({ q: '' }); });
    bindRows(content, aliasDomains, 'data-ad', {
      edit: row => aliasDomainForm(domain.domain, row, domains),
      delete: async row => {
        if (!await confirmModal(t('Delete alias domain'), t('Delete the alias domain {a} → {b}?', { a: row.alias_domain, b: row.target_domain }))) return;
        await api.del(`/alias-domains/${enc(row.alias_domain)}`);
        render();
      },
    });
    $$('tr[data-item]', content).forEach(rowEl => {
      const item = shown[Number(rowEl.dataset.item)];
      const button = $('[data-edit]', rowEl);
      if (!button) return;
      button.onclick = () => openEditor(rowEl, item, domain.domain).catch(error => showToast(error.message, true));
      rowEl.classList.add('clickable');
      rowEl.onclick = event => { if (!event.target.closest('button,a') && !getSelection()?.toString()) button.click(); };
    });
  }

  function closeEditor() {
    const open = $('tr.editor');
    if (!open) return;
    const source = open.previousElementSibling;
    source.hidden = false;
    open.remove();
    $('[data-edit]', source)?.focus();
  }

  async function openEditor(rowEl, item, domain) {
    closeEditor();
    const host = h('div');
    const extra = h('div', { class: 'editor-links' });
    const cell = h('td', { colspan: '6' }, host, extra);
    const editor = h('tr', { class: 'editor' }, cell);
    const options = { host, onClose: closeEditor, title: item.name };
    if (item.kind === 'mb') await mailboxForm(domain, item.row, options); else await aliasForm(domain, item.row, options);
    rowEl.after(editor);
    rowEl.hidden = true;
    $('input:not([readonly]):not([type=checkbox]),textarea', host)?.focus();
    const add = (label, action, cls = '') => {
      extra.append(h('button', {
        type: 'button', class: `link ${cls}`,
        onclick: async () => { try { await action(); } catch (error) { showToast(error.message, true); } },
      }, label));
    };
    const { row } = item;
    if (item.kind === 'mb') {
      if (P('edit_mailbox_forwarding')) add(t('Forwarding'), () => forwardingForm(row));
      if (P('edit_vacation')) add(t('Auto-reply'), () => navigate(['vacation', row.username]));
      add(t('Delete mailbox'), async () => {
        if (!await confirmModal(t('Delete mailbox'), t('Delete the mailbox {m}? Its alias, auto-reply, fetchmail entries and quota data are removed as well. Mail files on the server are only removed by a configured deletion hook.', { m: row.username }))) return;
        await api.del(`/mailboxes/${enc(row.username)}`);
        invalidateDomains();
        showToast('Mailbox deleted');
        render();
      }, 'danger');
    } else if (row.can_delete) {
      add(t('Delete alias'), async () => {
        if (!await confirmModal(t('Delete alias'), t('Delete the alias {a}?', { a: row.address }))) return;
        await api.del(`/aliases/${enc(row.address)}`);
        invalidateDomains();
        render();
      }, 'danger');
    }
    editor.onkeydown = event => { if (event.key === 'Escape') { event.stopPropagation(); closeEditor(); } };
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

  window.DOMAIN_VIEWS = { ownMailbox, domainRegister };
})();
