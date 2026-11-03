(() => {
  'use strict';
  const { S, api, esc, icon, pageHead, table, formModal, confirmModal, promptModal, textModal, showToast, t } = window.UI;
  const content = () => document.querySelector('#content');
  const enc = encodeURIComponent;
  const number = value => Number(value || 0);
  const yes = value => t(value ? 'Tak' : 'Nie');
  const actionIcons = {
    'Edytuj': 'square-pen', 'Usuń': 'trash', 'Hasło': 'shield-alert', 'DNS': 'refresh-cw',
    'Edytuj AD': 'square-pen', 'Usuń AD': 'trash', 'Edytuj map.': 'square-pen', 'Usuń map.': 'trash',
    'Odłącz': 'link', 'Usuń plik': 'trash', 'Usuń app': 'trash', 'Usuń wyjątek': 'trash',
  };
  const action = (label, danger = false) => `<button class="btn mini action-btn ${danger ? 'danger' : ''}" data-act="${esc(label)}">${actionIcons[label] ? icon(actionIcons[label]) : ''}<span>${esc(t(label))}</span></button>`;
  const domainOfAddress = value => String(value || '').includes('@') ? String(value).split('@').pop() : '';
  const percent = (value, limit) => limit > 0 ? Math.max(0, Math.min(100, Math.round((value / limit) * 100))) : 0;
  const quotaMultiplier = () => Number(S.runtime?.defaults?.quota_multiplier || 1024000);
  const mbFromBytes = value => Math.round(Number(value || 0) / quotaMultiplier());
  const progress = (value, limit, options = {}) => {
    const unlimited = !limit || limit <= 0;
    const p = unlimited ? 0 : percent(value, limit);
    const medium = Number(S.runtime?.defaults?.quota_level_med_pct ?? 55);
    const high = Number(S.runtime?.defaults?.quota_level_high_pct ?? 90);
    const level = !unlimited && p >= high ? 'high' : (!unlimited && p >= medium ? 'medium' : 'normal');
    const label = options.label || `${value}/${unlimited ? '∞' : limit}`;
    const progressValue = unlimited ? 100 : p;
    return `<div class="progress-cell" title="${esc(label)}"><div class="progress-meta">${options.icon ? icon(options.icon) : ''}<span>${esc(label)}</span>${!unlimited && options.percent !== false ? `<strong>${p}%</strong>` : ''}</div><progress class="progress-track ${unlimited ? 'unlimited' : ''} ${level}" max="100" value="${progressValue}" aria-label="${esc(label)}"></progress></div>`;
  };
  const domainPicker = (id, domains, selected) => `<div class="domain-picker"><label><span>${esc(t('Domena'))}</span><select id="${id}" class="compact-select">${domains.map(domain => `<option value="${esc(domain)}" ${domain === selected ? 'selected' : ''}>${esc(domain)}</option>`).join('')}</select><span class="domain-loading" aria-hidden="true">${icon('refresh-cw')}</span></label></div>`;
  const readonlyDomain = domain => `<div class="domain-picker readonly-domain"><label><span>${esc(t('Domena'))}</span><div class="readonly-domain-value">${icon('folder')}<span class="mono">${esc(domain || '—')}</span>${icon('shield-alert')}</div></label></div>`;
  const mailboxQuota = (row, domainMaxMb = 0) => {
    const limitBytes = Number(row.quota || 0);
    const usedBytes = row.used_quota_bytes == null ? null : Number(row.used_quota_bytes || 0);
    const limitMb = mbFromBytes(limitBytes);
    if (usedBytes != null && limitBytes > 0) {
      return progress(usedBytes, limitBytes, { icon: 'archive', label: `${mbFromBytes(usedBytes)} / ${limitMb} MB` });
    }
    if (limitBytes > 0 && Number(domainMaxMb || 0) > 0) {
      const maxBytes = Number(domainMaxMb) * quotaMultiplier();
      return progress(limitBytes, maxBytes, { icon: 'archive', label: `${limitMb} / ${domainMaxMb} MB`, percent: true });
    }
    if (limitBytes <= 0) return progress(0, 0, { icon: 'archive', label: '∞' });
    return `<span class="metric-inline">${icon('archive')}${limitMb} MB</span>`;
  };
  // The alias list is already split by purpose. Keep Status intentionally
  // simple and unambiguous instead of exposing delivery diagnostics here.
  const aliasStatus = () => '<span class="badge">Alias</span>';

  function bind(rows, handlers, scope = document) {
    rows.forEach((row, index) => {
      for (const [label, handler] of Object.entries(handlers)) {
        scope.querySelectorAll(`[data-row="${index}"] [data-act="${label}"]`).forEach(button => {
          button.onclick = () => handler(row);
        });
      }
    });
  }

  function splitList(value) {
    return String(value || '').split(/[\n,]+/).map(item => item.trim()).filter(Boolean);
  }

  async function overview() {
    const data = await api('/overview');
    const motd = S.me.role === 'global_admin' ? S.runtime?.defaults?.motd_superadmin : (S.me.kind === 'admin' ? S.runtime?.defaults?.motd_admin : S.runtime?.defaults?.motd_user);
    if (S.me.kind === 'user') {
      const [mailboxes, aliases] = await Promise.all([api('/mailboxes'), api('/aliases')]);
      const mailbox = mailboxes[0];
      const alias = aliases.find(row => row.address === S.me.username) || aliases[0];
      if (!mailbox) {
        content().innerHTML = pageHead('Przegląd', 'Twoja skrzynka pocztowa') + '<div class="empty">Nie znaleziono danych skrzynki dla zalogowanego konta.</div>';
        return;
      }
      const quota = mailboxQuota(mailbox, 0);
      const targets = alias?.goto || [];
      content().innerHTML = pageHead('Przegląd', 'Twoja skrzynka pocztowa') +
        (motd ? `<div class="notice motd">${esc(motd)}</div>` : '') +
        `<div class="cards user-overview-cards">
          <div class="card metric-card">${icon('mail')}<div><div class="k">Adres</div><div class="v mailbox-address">${esc(mailbox.username)}</div></div></div>
          <div class="card metric-card">${icon('folder')}<div><div class="k">Domena</div><div class="v small-value mono">${esc(mailbox.domain)}</div></div></div>
          <div class="card metric-card quota-card">${icon('archive')}<div><div class="k">Quota</div>${quota}</div></div>
          <div class="card metric-card">${icon('calendar-days')}<div><div class="k">Vacation</div><div class="v small-value">${mailbox.vacation_active ? t('Aktywny') : t('Nieaktywny')}</div></div></div>
        </div><div class="spacer"></div>
        <div class="two-col user-account-grid">
          <div class="panel"><div class="panel-head">Dane skrzynki</div><div class="account-facts panel-pad">
            <div><span>Nazwa</span><strong>${esc(mailbox.name || '—')}</strong></div>
            <div><span>Status</span><strong>${mailbox.active ? t('Aktywna') : t('Nieaktywna')}</strong></div>
            <div><span>SMTP AUTH</span><strong>${mailbox.smtp_active == null ? '—' : yes(mailbox.smtp_active)}</strong></div>
            <div><span>Wygasanie hasła</span><strong>${esc(mailbox.password_expiry || '—')}</strong></div>
            <div><span>E-mail odzyskiwania</span><strong>${esc(mailbox.email_other || '—')}</strong></div>
            <div><span>Utworzona</span><strong>${esc(mailbox.created || '—')}</strong></div>
            <div><span>Zmodyfikowana</span><strong>${esc(mailbox.modified || '—')}</strong></div>
          </div></div>
          <div class="panel"><div class="panel-head">Dostarczanie i aliasy</div><div class="panel-pad">
            <div class="account-facts">
              <div><span>Self alias</span><strong class="mono">${esc(alias?.address || mailbox.username)}</strong></div>
              <div><span>Cele</span><strong>${targets.length}</strong></div>
            </div>
            <div class="delivery-targets">${targets.length ? targets.map(target => `<span class="badge">${esc(target)}</span>`).join('') : '<span class="muted">Brak celów aliasu.</span>'}</div>
          </div></div>
        </div>`;
      return;
    }
    content().innerHTML = pageHead('Przegląd', 'Stan wirtualnej poczty i aktywnych funkcji') +
      (motd ? `<div class="notice motd">${esc(motd)}</div>` : '') +
      `<div class="cards">
        <div class="card"><div class="k">Domeny</div><div class="v">${data.domains}</div></div>
        <div class="card"><div class="k">Skrzynki</div><div class="v">${data.mailboxes}</div></div>
        <div class="card"><div class="k">Aliasy</div><div class="v">${data.aliases}</div></div>
        <div class="card"><div class="k">Rola</div><div class="v small-value">${esc(data.role)}</div></div>
      </div><div class="spacer"></div>
      <div class="panel"><div class="panel-head">Aktywne moduły</div><div class="feature-grid panel-pad">${Object.entries(data.features).map(([key, value]) => `<div class="feature"><span>${esc(key)}</span>${typeof value === 'boolean' ? (value ? '<span class="badge ok">ON</span>' : '<span class="badge off">OFF</span>') : `<span class="badge">${esc(value)}</span>`}</div>`).join('')}</div></div>`;
  }

  async function domains() {
    const rows = await api('/domains');
    const showMaxQuota = !S.features.domain_list_hide_maxquota;
    const showPasswordExpiry = Boolean(S.features.password_expiration && !S.features.domain_list_hide_password_expiry && rows.some(row => row.password_expiry != null));
    const headers = ['Domena', 'Opis', 'Skrzynki', 'Aliasy'];
    if (showMaxQuota) headers.push('Max quota');
    if (showPasswordExpiry) headers.push('Wygasanie hasła');
    headers.push('Transport', 'DNS', 'Aktywna', '');
    const add = S.me.role === 'global_admin' ? `<button id="addDomain" class="btn primary">${icon('plus')}Nowa domena</button>` : '';
    content().innerHTML = pageHead('Domeny', 'Limity, transport, DNS i stan domen', add) + table(
      headers,
      rows.map((row, index) => `<tr data-row="${index}">
        <td><button class="domain-link mono" data-open-domain="${esc(row.domain)}">${icon('folder')}<span>${esc(row.domain)}</span>${icon('chevron-right')}</button></td><td>${esc(row.description)}</td>
        <td>${progress(row.mailbox_count, row.mailboxes, { icon: 'mail' })}</td>
        <td>${progress(row.alias_count, row.aliases, { icon: 'forward' })}</td>
        ${showMaxQuota ? `<td><span class="metric-inline">${icon('archive')}${row.maxquota} MB</span></td>` : ''}
        ${showPasswordExpiry ? `<td>${row.password_expiry ? `${row.password_expiry} d` : '—'}</td>` : ''}
        <td>${esc(row.transport)}</td>
        <td>${row.dns_active == null ? '—' : (row.dns_active ? '<span class="badge ok">OK</span>' : '<span class="badge">?</span>')}</td>
        <td>${yes(row.active)}</td><td class="actions-cell">${S.me.role === 'global_admin' ? action('Edytuj') + action('Usuń', true) : ''} ${S.features.domain_dns_status_check ? action('DNS') : ''}</td>
      </tr>`)
    );
    if (S.me.role === 'global_admin') document.querySelector('#addDomain').onclick = () => domainForm();
    document.querySelectorAll('[data-open-domain]').forEach(button => {
      button.onclick = () => {
        S.cache.domainWorkspace = button.dataset.openDomain;
        S.cache.mailboxDomain = button.dataset.openDomain;
        S.cache.aliasDomain = button.dataset.openDomain;
        window.UI.go('domain');
      };
    });
    bind(rows, {
      Edytuj: row => domainForm(row),
      Usuń: async row => {
        if (await confirmModal('Usuń domenę', `Usunąć ${row.domain} wraz z danymi domeny?`)) {
          await api(`/domains/${enc(row.domain)}`, { method: 'DELETE' });
          showToast('Usunięto');
          domains();
        }
      },
      DNS: async row => {
        await api(`/domains/${enc(row.domain)}/dns-refresh`, { method: 'POST' });
        showToast('DNS odświeżony');
        domains();
      },
    });
  }

  function aliasDestinations(row) {
    if (Array.isArray(row?.goto)) return row.goto.filter(Boolean);
    if (typeof row?.goto === 'string') return row.goto.split(',').map(value => value.trim()).filter(Boolean);
    return [];
  }

  function aliasDisplayAddress(value) {
    const address = String(value || '');
    return address.startsWith('@') ? `*${address}` : address;
  }

  function aliasTargetsCell(row) {
    const targets = aliasDestinations(row);
    return targets.length ? targets.map(esc).join('<br>') : '<span class="muted">—</span>';
  }

  async function domainWorkspace() {
    const domain = S.cache.domainWorkspace;
    if (!domain) { await window.UI.go('domains'); return; }
    const [domainsRows, mailboxRows, aliasRows, aliasDomainRows] = await Promise.all([
      api('/domains'), api(`/mailboxes?domain=${enc(domain)}`), api(`/aliases?domain=${enc(domain)}`),
      S.me.kind === 'admin' && S.features.alias_domain ? api('/alias-domains') : Promise.resolve([]),
    ]);
    const row = domainsRows.find(item => item.domain === domain);
    if (!row) throw new Error('Domain not found');
    const mailboxes = mailboxRows;
    const aliases = aliasRows.filter(item => !item.is_mailbox);
    const indexedAliases = aliases.map((item, index) => ({ item, index }));
    const regularAliases = indexedAliases.filter(({ item }) => !item.technical);
    const technicalAliases = indexedAliases.filter(({ item }) => item.technical);
    const aliasDomains = aliasDomainRows.filter(item => item.alias_domain === domain || item.target_domain === domain);
    const workspaceAliasTable = entries => table(
      ['Adres', 'Cel', 'Opis', 'Status', 'Aktywny', ''],
      entries.map(({ item, index }) => {
        const canEditTechnical = !item.technical || S.me.role === 'global_admin' || S.features.special_alias_control;
        const editAction = canEditTechnical ? action('Edytuj') : '';
        const deleteAction = S.me.kind === 'admin' && canEditTechnical ? action('Usuń', true) : '';
        return `<tr data-ws-alias="${index}"><td class="mono">${esc(aliasDisplayAddress(item.address))}</td><td>${aliasTargetsCell(item)}</td><td>${esc(item.description)}</td><td>${aliasStatus(item.status)}</td><td>${yes(item.active)}</td><td class="actions-cell">${editAction}${deleteAction}</td></tr>`;
      })
    );
    const back = `<button id="domainBack" class="btn">${icon('arrow-left')}Domeny</button>`;
    const actions = `${back}${S.me.kind === 'admin' ? `<button id="domainAddMailbox" class="btn primary">${icon('plus')}Nowa skrzynka</button><button id="domainAddAlias" class="btn">${icon('forward')}Nowy alias</button>` : ''}${S.me.role === 'global_admin' ? `<button id="domainEdit" class="btn">${icon('square-pen')}Edytuj domenę</button>` : ''}`;
    const quotaKnown = mailboxes.filter(item => item.used_quota_bytes != null);
    const usedBytes = quotaKnown.reduce((sum, item) => sum + Number(item.used_quota_bytes || 0), 0);
    const quotaBytes = mailboxes.reduce((sum, item) => sum + Number(item.quota || 0), 0);
    content().innerHTML = pageHead(domain, 'Skrzynki, aliasy i ustawienia tej domeny', actions) +
      `<div class="cards domain-cards">
        <div class="card metric-card">${icon('mail')}<div><div class="k">Skrzynki</div><div class="v small-value">${mailboxes.length} / ${row.mailboxes === 0 ? '∞' : row.mailboxes}</div>${progress(mailboxes.length, row.mailboxes, { label: `${mailboxes.length}/${row.mailboxes === 0 ? '∞' : row.mailboxes}` })}</div></div>
        <div class="card metric-card">${icon('forward')}<div><div class="k">Aliasy</div><div class="v small-value">${aliases.length} / ${row.aliases === 0 ? '∞' : row.aliases}</div>${progress(aliases.length, row.aliases, { label: `${aliases.length}/${row.aliases === 0 ? '∞' : row.aliases}` })}</div></div>
        <div class="card metric-card">${icon('archive')}<div><div class="k">Quota</div><div class="v small-value">${quotaKnown.length ? `${mbFromBytes(usedBytes)} / ${mbFromBytes(quotaBytes)} MB` : `${row.maxquota} MB max`}</div>${quotaKnown.length && quotaBytes > 0 ? progress(usedBytes, quotaBytes, { label: `${mbFromBytes(usedBytes)} / ${mbFromBytes(quotaBytes)} MB` }) : ''}</div></div>
        <div class="card metric-card">${icon('shield-alert')}<div><div class="k">Status</div><div class="v small-value">${row.active ? 'ACTIVE' : 'DISABLED'}</div><div class="muted">${esc(row.transport || 'virtual')}</div></div></div>
      </div><div class="spacer"></div>
      <div class="workspace-grid">
        <section><div class="section-title">Skrzynki</div>${table(['Adres', 'Nazwa', 'Quota', 'SMTP', 'Vacation', ''], mailboxes.map((item, index) => `<tr data-ws-mailbox="${index}"><td class="mono">${esc(item.username)}</td><td>${esc(item.name)}</td><td>${mailboxQuota(item, row.maxquota)}</td><td>${item.smtp_active == null ? '—' : yes(item.smtp_active)}</td><td>${yes(item.vacation_active)}</td><td class="actions-cell">${action('Edytuj')}${action('Usuń', true)}</td></tr>`))}</section>
        <section><div class="section-title">Aliasy użytkowników</div>${workspaceAliasTable(regularAliases)}</section>
        ${technicalAliases.length ? `<section><div class="section-title">Aliasy techniczne</div>${workspaceAliasTable(technicalAliases)}</section>` : ''}
      </div>
      ${aliasDomains.length ? `<div class="section-title">Aliasy domen</div>${table(['Alias domeny', 'Domena docelowa', 'Opis', 'Aktywny'], aliasDomains.map(item => `<tr><td class="mono">${esc(item.alias_domain)}</td><td class="mono">${esc(item.target_domain)}</td><td>${esc(item.description)}</td><td>${yes(item.active)}</td></tr>`))}` : ''}`;
    document.querySelector('#domainBack').onclick = () => window.UI.go('domains');
    document.querySelector('#domainAddMailbox')?.addEventListener('click', () => mailboxForm({}, domain));
    document.querySelector('#domainAddAlias')?.addEventListener('click', () => aliasForm({}, domain));
    document.querySelector('#domainEdit')?.addEventListener('click', () => domainForm(row));
    mailboxes.forEach((item, index) => {
      const scope = `[data-ws-mailbox="${index}"]`;
      document.querySelector(`${scope} [data-act="Edytuj"]`)?.addEventListener('click', () => mailboxForm(item, domain));
      document.querySelector(`${scope} [data-act="Usuń"]`)?.addEventListener('click', async () => {
        if (!await confirmModal('Usuń skrzynkę', `Usunąć skrzynkę ${item.username}?`)) return;
        await api(`/mailboxes/${enc(item.username)}`, { method: 'DELETE' });
        domainWorkspace();
      });
    });
    aliases.forEach((item, index) => {
      const scope = `[data-ws-alias="${index}"]`;
      document.querySelector(`${scope} [data-act="Edytuj"]`)?.addEventListener('click', () => aliasForm(item, domain));
      document.querySelector(`${scope} [data-act="Usuń"]`)?.addEventListener('click', async () => {
        if (!await confirmModal('Usuń alias', `Usunąć alias ${aliasDisplayAddress(item.address)}?`)) return;
        await api(`/aliases/${enc(item.address)}`, { method: 'DELETE' });
        domainWorkspace();
      });
    });
  }

  function domainForm(row = {}) {
    formModal(row.domain ? 'Edytuj domenę' : 'Nowa domena', [
      { name: 'domain', label: 'Domena', required: true },
      { name: 'description', label: 'Opis' },
      { name: 'aliases', label: 'Limit aliasów', type: 'number' },
      { name: 'mailboxes', label: 'Limit skrzynek', type: 'number' },
      { name: 'maxquota', label: 'Max quota skrzynki [MB]', type: 'number' },
      { name: 'quota', label: 'Quota domeny [MB]', type: 'number' },
      ...(S.features.transport ? [{ name: 'transport', label: 'Transport' }] : []),
      ...(S.features.password_expiration ? [{ name: 'password_expiry', label: 'Ważność hasła [dni]', type: 'number' }] : []),
      { name: 'backupmx', label: 'Backup MX', type: 'checkbox', help: 'Domena jest backup MX' },
      { name: 'active', label: 'Aktywna', type: 'checkbox', help: 'Aktywna domena' },
      { name: 'default_aliases', label: 'Aliasy domyślne', type: 'checkbox', help: 'Utwórz abuse/hostmaster/postmaster/webmaster' },
    ], {
      domain: row.domain || '', description: row.description || '', aliases: row.aliases ?? 10,
      mailboxes: row.mailboxes ?? 10, maxquota: row.maxquota ?? 10, quota: row.quota ?? 2048,
      transport: row.transport || 'virtual', backupmx: row.backupmx || false, active: row.domain ? row.active : true,
      default_aliases: !row.domain, password_expiry: row.password_expiry ?? 0,
    }, async data => {
      const body = {
        ...data,
        aliases: number(data.aliases), mailboxes: number(data.mailboxes), maxquota: number(data.maxquota),
        quota: number(data.quota), password_expiry: number(data.password_expiry),
      };
      await api(row.domain ? `/domains/${enc(row.domain)}` : '/domains', {
        method: row.domain ? 'PUT' : 'POST', body: JSON.stringify(body),
      });
    });
  }

  async function mailboxes() {
    let domainRows = [];
    let domains = [];
    let selected = '';
    let rows = [];
    if (S.me.kind === 'admin') {
      domainRows = await api('/domains');
      domains = domainRows.map(row => row.domain).sort();
      selected = domains.includes(S.cache.mailboxDomain) ? S.cache.mailboxDomain : (domains.includes(S.cache.domainWorkspace) ? S.cache.domainWorkspace : domains[0]);
      S.cache.mailboxDomain = selected || '';
      rows = selected ? await api(`/mailboxes?domain=${enc(selected)}`) : [];
    } else {
      rows = await api('/mailboxes');
      domains = [...new Set(rows.map(row => row.domain || domainOfAddress(row.username)).filter(Boolean))].sort();
      selected = domains[0] || '';
    }
    const selectedDomain = domainRows.find(row => row.domain === selected);
    const add = S.me.kind === 'admin' ? `<button id="addMailbox" class="btn primary">${icon('plus')}Nowa skrzynka</button>` : '';
    const tools = domains.length > 1 ? domainPicker('mailboxDomainSelect', domains, selected) : '';
    const usedKnown = rows.some(row => row.used_quota_bytes != null);
    const used = rows.filter(row => row.used_quota_bytes != null).reduce((sum, row) => sum + Number(row.used_quota_bytes || 0), 0);
    const limit = rows.reduce((sum, row) => sum + Number(row.quota || 0), 0);
    content().innerHTML = pageHead('Skrzynki', 'Konta, quota, SMTP, dane odzyskiwania i vacation', add) +
      `<div class="list-toolbar">${tools}<div class="list-summary"><span>${icon('mail')} ${rows.length}</span>${limit > 0 && usedKnown ? `<span>${icon('archive')} ${mbFromBytes(used)} / ${mbFromBytes(limit)} MB</span>` : ''}</div></div><div class="section-title">${esc(selected || t('Skrzynki'))}</div>` + table(
      ['Adres', 'Nazwa', 'Maildir', 'Quota', 'SMTP', 'Recovery', 'Vacation', 'Aktywna', ''],
      rows.map((row, index) => `<tr data-row="${index}">
        <td class="mono">${esc(row.username)}</td><td>${esc(row.name)}</td><td class="mono">${esc(row.maildir)}</td>
        <td>${mailboxQuota(row, selectedDomain?.maxquota || 0)}</td>
        <td>${row.smtp_active == null ? '—' : yes(row.smtp_active)}</td><td>${row.email_other ? esc(row.email_other) : '—'}</td>
        <td>${yes(row.vacation_active)}</td><td>${yes(row.active)}</td>
        <td class="actions-cell">${S.me.kind === 'admin' ? action('Edytuj') + action('Usuń', true) : action('Hasło')}</td>
      </tr>`)
    );
    document.querySelector('#mailboxDomainSelect')?.addEventListener('change', async event => {
      event.target.disabled = true;
      S.cache.mailboxDomain = event.target.value;
      await mailboxes();
      translateCurrentContent();
    });
    if (S.me.kind === 'admin') document.querySelector('#addMailbox').onclick = () => mailboxForm({}, selected);
    bind(rows, {
      Edytuj: row => mailboxForm(row),
      Usuń: async row => {
        if (await confirmModal('Usuń skrzynkę', `Usunąć skrzynkę ${row.username}?`)) {
          await api(`/mailboxes/${enc(row.username)}`, { method: 'DELETE' });
          showToast('Skrzynka usunięta');
          mailboxes();
        }
      },
      Hasło: () => window.UI.go('security'),
    });
  }

  function translateCurrentContent() {
    // The normal router translates after page render. Domain-switch refreshes happen in-place.
    const root = content();
    if (root && window.UI.translateDom) window.UI.translateDom(root);
  }

  function mailboxForm(row = {}, domainOverride = '') {
    const domain = row.domain || domainOverride || S.cache.mailboxDomain || (S.me.domains || []).find(item => item !== 'ALL') || '';
    const localPart = row.local_part || (row.username ? row.username.split('@')[0] : '');
    const fields = [
      { name: 'local_part', label: 'Adres e-mail', required: true, readonly: !!row.username, help: domain ? `Wpisz tylko nazwę przed @${domain}` : 'Wpisz tylko część przed znakiem @' },
      { name: 'domain', label: 'Domena', required: true, readonly: true },
      ...(S.features.edit_mailbox_name ? [{ name: 'name', label: 'Nazwa wyświetlana' }] : []),
      { name: 'password', label: row.username ? 'Nowe hasło (puste = bez zmian)' : 'Hasło', type: 'password', autocomplete: 'new-password', required: !row.username, generate: !!S.features.generate_password },
      { name: 'quota', label: 'Quota [MB]', type: 'number', min: 0 },
      { name: 'phone', label: 'Telefon' },
      { name: 'email_other', label: 'Drugi e-mail / recovery', type: 'email' },
      { name: 'active', label: 'Aktywna', type: 'checkbox', help: 'Logowanie i dostarczanie aktywne' },
      { name: 'smtp_active', label: 'SMTP aktywny', type: 'checkbox', help: 'Zezwalaj na SMTP AUTH' },
      { name: 'send_welcome', label: 'Wiadomość powitalna', type: 'checkbox', help: 'Wyślij po utworzeniu' },
    ];
    formModal(row.username ? 'Edytuj skrzynkę' : 'Nowa skrzynka', fields, {
      local_part: localPart, domain, name: row.name || '', password: '',
      quota: row.quota ? mbFromBytes(row.quota) : 10,
      phone: row.phone || '', email_other: row.email_other || '', active: row.username ? row.active : true,
      smtp_active: row.smtp_active ?? true, send_welcome: false,
    }, async data => {
      const body = {
        username: row.username || null,
        local_part: row.username ? null : data.local_part,
        domain: data.domain,
        name: S.features.edit_mailbox_name ? data.name : (row.name || ''), password: data.password || null,
        quota: number(data.quota), phone: data.phone, email_other: data.email_other,
        active: data.active, smtp_active: data.smtp_active, send_welcome: data.send_welcome,
      };
      await api(row.username ? `/mailboxes/${enc(row.username)}` : '/mailboxes', {
        method: row.username ? 'PUT' : 'POST', body: JSON.stringify(body),
      });
      if (!row.username && S.features.show_password && data.password) {
        return { reveal: { title: 'Hasło nowej skrzynki', text: `${data.local_part}@${data.domain}
${data.password}` } };
      }
      return { message: row.username ? 'Skrzynka zapisana' : 'Skrzynka utworzona' };
    });
  }

  async function aliases() {
    let domainRows = [];
    let domains = [];
    let selected = '';
    let aliasRows = [];
    let aliasDomainRows = [];
    if (S.me.kind === 'admin') {
      domainRows = await api('/domains');
      domains = domainRows.map(row => row.domain).sort();
      selected = domains.includes(S.cache.aliasDomain) ? S.cache.aliasDomain : (domains.includes(S.cache.domainWorkspace) ? S.cache.domainWorkspace : domains[0]);
      S.cache.aliasDomain = selected || '';
      [aliasRows, aliasDomainRows] = await Promise.all([
        selected ? api(`/aliases?domain=${enc(selected)}`) : Promise.resolve([]),
        S.features.alias_domain ? api('/alias-domains') : Promise.resolve([]),
      ]);
    } else {
      aliasRows = await api('/aliases');
      domains = (S.me.domains || []).filter(domain => domain !== 'ALL');
      if (!domains.length) domains = [...new Set(aliasRows.map(row => row.domain || domainOfAddress(row.address)).filter(Boolean))].sort();
      selected = domains[0] || domainOfAddress(S.me.username) || '';
    }
    const filteredAliases = aliasRows;
    const filteredAliasDomains = selected ? aliasDomainRows.filter(row => row.alias_domain === selected || row.target_domain === selected) : aliasDomainRows;
    const hasInactive = filteredAliases.some(row => !row.active && !row.is_mailbox);
    const inactiveAction = S.me.kind === 'admin' && hasInactive ? `<button id="deleteInactive" class="btn danger">${icon('trash')}Usuń nieaktywne</button>` : '';
    const add = S.me.kind === 'admin' ? `<button id="addAlias" class="btn primary">${icon('plus')}Nowy alias</button>${S.features.alias_domain ? `<button id="addAliasDomain" class="btn">${icon('folder-plus')}Alias domeny</button>` : ''}${inactiveAction}` : '';
    const tools = S.me.kind === 'user' ? readonlyDomain(selected) : (domains.length > 1 ? domainPicker('aliasDomainSelect', domains, selected) : readonlyDomain(selected));
    const indexedAliases = filteredAliases.map((row, index) => ({ row, index }));
    const aliasTableFor = entries => table(
      ['Adres', 'Cel', 'Opis', 'Status', 'Mailbox', 'Aktywny', ''],
      entries.map(({ row, index }) => {
        const canEditTechnical = !row.technical || S.me.role === 'global_admin' || S.features.special_alias_control;
        const editAction = canEditTechnical ? action('Edytuj') : '';
        const deleteAction = !row.is_mailbox && S.me.kind === 'admin' && canEditTechnical ? action('Usuń', true) : '';
        return `<tr data-row="${index}"><td class="mono">${esc(aliasDisplayAddress(row.address))}</td><td>${aliasTargetsCell(row)}</td><td>${esc(row.description)}</td><td>${aliasStatus(row.status)}</td><td>${yes(row.is_mailbox)}</td><td>${yes(row.active)}</td><td class="actions-cell">${editAction}${deleteAction}</td></tr>`;
      })
    );
    let aliasSections;
    if (S.me.kind === 'admin') {
      const technical = indexedAliases.filter(item => item.row.technical);
      const regular = indexedAliases.filter(item => !item.row.technical);
      aliasSections = `<div class="alias-section"><div class="section-title">Aliasy użytkowników</div>${aliasTableFor(regular)}</div>` +
        (technical.length ? `<div class="alias-section"><div class="section-title">Aliasy techniczne</div>${aliasTableFor(technical)}</div>` : '');
    } else {
      aliasSections = `<div class="section-title">${esc(selected || t('Aliasy'))}</div>${aliasTableFor(indexedAliases)}`;
    }
    const domainTable = filteredAliasDomains.length || (S.me.kind === 'admin' && S.features.alias_domain)
      ? `<div class="section-title">Aliasy domen</div>${table(['Alias domeny', 'Domena docelowa', 'Opis', 'Aktywny', ''], filteredAliasDomains.map((row, index) => `<tr data-ad-row="${index}"><td class="mono">${esc(row.alias_domain)}</td><td class="mono">${esc(row.target_domain)}</td><td>${esc(row.description)}</td><td>${yes(row.active)}</td><td class="actions-cell">${action('Edytuj AD')}${action('Usuń AD', true)}</td></tr>`))}`
      : '';
    content().innerHTML = pageHead('Aliasy', 'Przekierowania, self-aliasy skrzynek i alias-domains', add) + `<div class="list-toolbar">${tools}<div class="list-summary"><span>${icon('forward')} ${filteredAliases.length}</span><span>${icon('folder-plus')} ${filteredAliasDomains.length}</span></div></div>` + aliasSections + domainTable;
    document.querySelector('#aliasDomainSelect')?.addEventListener('change', async event => {
      event.target.disabled = true;
      S.cache.aliasDomain = event.target.value;
      await aliases();
      translateCurrentContent();
    });
    if (S.me.kind === 'admin') document.querySelector('#addAlias').onclick = () => aliasForm({}, selected);
    const addAliasDomain = document.querySelector('#addAliasDomain');
    if (addAliasDomain) addAliasDomain.onclick = () => aliasDomainForm({}, selected);
    const deleteInactive = document.querySelector('#deleteInactive');
    if (deleteInactive) deleteInactive.onclick = async () => {
      if (!await confirmModal('Usuń nieaktywne aliasy', `Usunąć wszystkie nieaktywne forwardy w domenie ${selected}? Tej operacji nie można cofnąć.`)) return;
      const result = await api(`/aliases/delete-inactive/${enc(selected)}`, { method: 'POST' });
      showToast(`Usunięto: ${result.deleted}, pominięto: ${result.skipped}`);
      aliases();
    };
    bind(filteredAliases, {
      Edytuj: row => aliasForm(row),
      Usuń: async row => {
        if (await confirmModal('Usuń alias', `Usunąć alias ${aliasDisplayAddress(row.address)}?`)) {
          await api(`/aliases/${enc(row.address)}`, { method: 'DELETE' });
          showToast('Alias usunięty');
          aliases();
        }
      },
    });
    filteredAliasDomains.forEach((row, index) => {
      document.querySelectorAll(`[data-ad-row="${index}"] [data-act="Edytuj AD"]`).forEach(button => { button.onclick = () => aliasDomainForm(row); });
      document.querySelectorAll(`[data-ad-row="${index}"] [data-act="Usuń AD"]`).forEach(button => {
        button.onclick = async () => {
          if (await confirmModal('Usuń alias domeny', `Usunąć alias domeny ${row.alias_domain}?`)) {
            await api(`/alias-domains/${enc(row.alias_domain)}`, { method: 'DELETE' });
            aliases();
          }
        };
      });
    });
  }

  async function aliasForm(row = {}, domainOverride = '') {
    const domain = row.domain || domainOverride || S.cache.aliasDomain || (S.me.domains || []).find(item => item !== 'ALL') || '';
    const userEdit = S.me.kind === 'user' && Boolean(row.address);
    const localPart = row.address ? (row.address.startsWith('@') ? '*' : row.address.split('@')[0]) : '';
    const selfTarget = row.address || '';
    const rowTargets = aliasDestinations(row);
    const visibleTargets = rowTargets.filter(value => !selfTarget || value.toLowerCase() !== selfTarget.toLowerCase());
    const keepsLocalDelivery = Boolean(row.is_mailbox && rowTargets.some(value => value.toLowerCase() === selfTarget.toLowerCase()));
    let defaultGoto = '';
    if (!row.address && S.me.kind === 'admin') {
      try {
        const preferences = await api('/preferences');
        defaultGoto = preferences.find(pref => pref.key === 'alias_goto_default')?.value || '';
      } catch {}
    }

    const fields = userEdit ? [
      { name: 'goto', label: 'Cele (jeden na linię)', type: 'textarea', wide: true, help: 'Podaj wyłącznie adresy docelowe przekierowania.' },
      ...(row.is_mailbox ? [{ name: 'store_and_forward', label: 'Store & forward', type: 'checkbox', help: 'Jeśli adres jest skrzynką, zachowaj lokalne dostarczanie' }] : []),
      { name: 'active', label: 'Aktywny', type: 'checkbox', help: 'Alias aktywny' },
    ] : [
      { name: 'local_part', label: 'Adres aliasu', required: true, readonly: !!row.address, help: domain ? `Wpisz nazwę przed @${domain} albo * dla catch-all` : 'Wpisz część przed @ albo * dla catch-all' },
      { name: 'domain', label: 'Domena', required: true, readonly: true },
      { name: 'goto', label: 'Cele (jeden na linię)', type: 'textarea', wide: true },
      { name: 'description', label: 'Opis', wide: true },
      ...(row.is_mailbox ? [{ name: 'store_and_forward', label: 'Store & forward', type: 'checkbox', help: 'Jeśli adres jest skrzynką, zachowaj lokalne dostarczanie' }] : []),
      ...(!row.address ? [{ name: 'save_goto_default', label: 'Zapamiętaj cele', type: 'checkbox', help: 'Zapisz jako domyślny cel nowych aliasów dla tego administratora' }] : []),
      { name: 'active', label: 'Aktywny', type: 'checkbox', help: 'Alias aktywny' },
    ];

    formModal(row.address ? 'Edytuj alias' : 'Nowy alias', fields, {
      local_part: localPart,
      domain,
      goto: row.address ? visibleTargets.join('\n') : defaultGoto,
      description: row.description || '',
      store_and_forward: keepsLocalDelivery,
      save_goto_default: false,
      active: row.address ? row.active : true,
    }, async data => {
      const body = {
        address: row.address || null,
        local_part: row.address ? null : data.local_part,
        domain,
        goto: splitList(data.goto),
        description: userEdit ? (row.description || '') : data.description,
        store_and_forward: row.is_mailbox ? Boolean(data.store_and_forward) : false,
        save_goto_default: userEdit ? false : !!data.save_goto_default,
        active: data.active,
      };
      await api(row.address ? `/aliases/${enc(row.address)}` : '/aliases', {
        method: row.address ? 'PUT' : 'POST', body: JSON.stringify(body),
      });
    });
  }

  function aliasDomainForm(row = {}, domainOverride = '') {
    formModal(row.alias_domain ? 'Edytuj alias domeny' : 'Nowy alias domeny', [
      { name: 'alias_domain', label: 'Domena aliasowa', required: true },
      { name: 'target_domain', label: 'Domena docelowa', required: true },
      { name: 'description', label: 'Opis', wide: true },
      { name: 'active', label: 'Aktywny', type: 'checkbox', help: 'Alias domeny aktywny' },
    ], {
      alias_domain: row.alias_domain || '', target_domain: row.target_domain || domainOverride || '', description: row.description || '', active: row.alias_domain ? row.active : true,
    }, async data => {
      await api(row.alias_domain ? `/alias-domains/${enc(row.alias_domain)}` : '/alias-domains', {
        method: row.alias_domain ? 'PUT' : 'POST', body: JSON.stringify(data),
      });
    });
  }

  async function admins() {
    const rows = await api('/admins');
    content().innerHTML = pageHead('Administratorzy', 'Global-admin i administratorzy domen', `<button id="addAdmin" class="btn primary">${icon('plus')}Nowy administrator</button>`) + table(
      ['Login', 'Rola', 'Domeny', 'TOTP', 'Recovery', 'Aktywny', ''],
      rows.map((row, index) => `<tr data-row="${index}"><td class="mono">${esc(row.username)}</td><td>${row.superadmin ? 'global-admin' : 'admin'}</td><td>${row.domains.map(esc).join(', ')}</td><td>${yes(row.totp_enabled)}</td><td>${row.email_other ? esc(row.email_other) : '—'}</td><td>${yes(row.active)}</td><td class="actions-cell">${action('Edytuj')}${row.username !== S.me.username ? action('Usuń', true) : ''}</td></tr>`)
    );
    document.querySelector('#addAdmin').onclick = () => adminForm();
    bind(rows, {
      Edytuj: row => adminForm(row),
      Usuń: async row => {
        if (await confirmModal('Usuń administratora', `Usunąć administratora ${row.username}?`)) {
          await api(`/admins/${enc(row.username)}`, { method: 'DELETE' });
          admins();
        }
      },
    });
  }

  function adminForm(row = {}) {
    formModal(row.username ? 'Edytuj administratora' : 'Nowy administrator', [
      { name: 'username', label: 'Login e-mail', required: true, readonly: !!row.username },
      { name: 'password', label: row.username ? 'Nowe hasło (puste = bez zmian)' : 'Hasło', type: 'password', required: !row.username, autocomplete: 'new-password', generate: !!S.features.generate_password },
      { name: 'domains', label: 'Domeny (po przecinku)', wide: true },
      { name: 'superadmin', label: 'Global admin', type: 'checkbox', help: 'Pełny dostęp do wszystkich domen' },
      { name: 'active', label: 'Aktywny', type: 'checkbox', help: 'Konto aktywne' },
      { name: 'phone', label: 'Telefon' },
      { name: 'email_other', label: 'Drugi e-mail / recovery', type: 'email' },
    ], {
      username: row.username || '', password: '', domains: (row.domains || []).filter(item => item !== 'ALL').join(', '),
      superadmin: row.superadmin || false, active: row.username ? row.active : true, phone: row.phone || '', email_other: row.email_other || '',
    }, async data => {
      const body = {
        username: data.username, password: data.password || null, domains: splitList(data.domains),
        superadmin: data.superadmin, active: data.active, phone: data.phone, email_other: data.email_other,
      };
      await api(row.username ? `/admins/${enc(row.username)}` : '/admins', {
        method: row.username ? 'PUT' : 'POST', body: JSON.stringify(body),
      });
      if (!row.username && S.features.show_password && data.password) {
        return { reveal: { title: 'Hasło administratora', text: `${data.username}\n${data.password}` } };
      }
      return { message: row.username ? 'Administrator zapisany' : 'Administrator utworzony' };
    });
  }

  async function fetchmail() {
    const rows = await api('/fetchmail');
    content().innerHTML = pageHead('Fetchmail', 'Pobieranie poczty ze zdalnych skrzynek', `<button id="addFetch" class="btn primary">${icon('plus')}Nowy wpis</button>`) + table(
      ['Mailbox', 'Serwer', 'Użytkownik', 'Protokół', 'SSL', 'Co ile', 'Status', 'Aktywny', ''],
      rows.map((row, index) => `<tr data-row="${index}"><td>${esc(row.mailbox)}</td><td>${esc(row.src_server)}${row.src_port ? `:${row.src_port}` : ''}</td><td>${esc(row.src_user)}</td><td>${esc(row.protocol || '')}</td><td>${yes(row.usessl)}</td><td>${row.poll_time} min</td><td>${esc(row.returned_text || '')}</td><td>${yes(row.active)}</td><td class="actions-cell">${action('Edytuj')}${action('Usuń', true)}</td></tr>`)
    );
    document.querySelector('#addFetch').onclick = () => fetchForm();
    bind(rows, {
      Edytuj: row => fetchForm(row),
      Usuń: async row => {
        if (await confirmModal('Usuń fetchmail', 'Usunąć wpis fetchmail?')) {
          await api(`/fetchmail/${row.id}`, { method: 'DELETE' });
          fetchmail();
        }
      },
    });
  }

  function fetchForm(row = {}) {
    const advanced = S.features.fetchmail_extra_options ? [
      { name: 'extra_options', label: 'Extra options', wide: true },
      { name: 'mda', label: 'MDA', wide: true },
    ] : [];
    formModal(row.id ? 'Edytuj fetchmail' : 'Nowy fetchmail', [
      { name: 'mailbox', label: 'Docelowa skrzynka', required: true },
      { name: 'src_server', label: 'Serwer źródłowy', required: true },
      { name: 'src_port', label: 'Port', type: 'number' },
      { name: 'src_user', label: 'Użytkownik źródłowy', required: true },
      { name: 'src_password', label: row.id ? 'Nowe hasło źródłowe (puste = bez zmian)' : 'Hasło źródłowe', type: 'password', required: !row.id },
      { name: 'src_folder', label: 'Folder źródłowy' },
      { name: 'protocol', label: 'Protokół', type: 'select', options: [['POP3', 'POP3'], ['IMAP', 'IMAP']] },
      { name: 'poll_time', label: 'Interwał [min]', type: 'number' },
      { name: 'usessl', label: 'SSL/TLS', type: 'checkbox', help: 'Użyj SSL' },
      { name: 'sslcertck', label: 'Weryfikacja certyfikatu', type: 'checkbox', help: 'Weryfikuj certyfikat serwera' },
      { name: 'keep', label: 'Keep', type: 'checkbox', help: 'Pozostaw wiadomości na serwerze' },
      { name: 'fetchall', label: 'Fetch all', type: 'checkbox', help: 'Pobierz także stare' },
      ...advanced,
      { name: 'active', label: 'Aktywny', type: 'checkbox', help: 'Wpis aktywny' },
    ], {
      mailbox: row.mailbox || '', src_server: row.src_server || '', src_port: row.src_port || '', src_user: row.src_user || '',
      src_password: '', src_folder: row.src_folder || '', protocol: row.protocol || 'POP3', poll_time: row.poll_time || 10,
      usessl: row.usessl || false, sslcertck: row.sslcertck || false, keep: row.keep || false, fetchall: row.fetchall || false,
      extra_options: row.extra_options || '', mda: row.mda || '', active: row.id ? row.active : true,
    }, async data => {
      const body = {
        mailbox: data.mailbox, src_server: data.src_server, src_port: data.src_port ? number(data.src_port) : null,
        src_auth: 'password', src_user: data.src_user, src_password: data.src_password, src_folder: data.src_folder,
        poll_time: number(data.poll_time), fetchall: data.fetchall, keep: data.keep, protocol: data.protocol,
        usessl: data.usessl, sslcertck: data.sslcertck, sslcertpath: '', sslfingerprint: '',
        extra_options: data.extra_options || '', mda: data.mda || '', active: data.active,
      };
      await api(row.id ? `/fetchmail/${row.id}` : '/fetchmail', { method: row.id ? 'PUT' : 'POST', body: JSON.stringify(body) });
    });
  }

  function defaultVacation(mailbox) {
    const localDate = date => new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
    const now = new Date();
    return {
      email: mailbox,
      subject: 'Out of office',
      body: '',
      interval_time: 0,
      active_from: localDate(now),
      active_until: localDate(new Date(now.getTime() + 7 * 86400000)),
      active: true,
    };
  }

  const vacationDate = value => String(value || '').slice(0, 10);

  function vacationMailboxPicker(mailboxes) {
    return new Promise(resolve => {
      const modal = document.querySelector('#modal');
      modal.innerHTML = `<form id="vacationMailboxPickerForm">
        <div class="modal-head"><h2>${esc(t('Vacation'))}</h2><button class="btn ghost" type="button" data-cancel>${icon('x')}</button></div>
        <div class="modal-body modal-body-single"><div class="vacation-mailbox-picker">
          <label class="field"><span>${esc(t('Skrzynka dla autorespondera'))}</span><input id="vacationMailboxSearch" name="mailbox" type="text" inputmode="email" autocomplete="off" placeholder="user@example.org" required></label>
          <div class="muted">${esc(t('Wpisz adres lub wyszukaj skrzynkę po adresie albo nazwie.'))}</div>
          <div id="vacationMailboxResults" class="vacation-mailbox-results"></div>
          <div id="vacationMailboxError" class="muted"></div>
        </div></div>
        <div class="modal-foot"><button class="btn" type="button" data-cancel>${esc(t('Anuluj'))}</button><button class="btn primary" type="submit">${esc(t('Edytuj autoresponder'))}</button></div>
      </form>`;
      const form = modal.querySelector('#vacationMailboxPickerForm');
      const input = modal.querySelector('#vacationMailboxSearch');
      const results = modal.querySelector('#vacationMailboxResults');
      const error = modal.querySelector('#vacationMailboxError');
      let filtered = [];
      let settled = false;
      const onCancel = event => { event.preventDefault(); finish(null); };
      const finish = value => {
        if (settled) return;
        settled = true;
        modal.removeEventListener('cancel', onCancel);
        if (modal.open) modal.close();
        modal.innerHTML = '';
        resolve(value);
      };
      const render = () => {
        const query = input.value.trim().toLowerCase();
        filtered = mailboxes.filter(row => !query || row.username.toLowerCase().includes(query) || String(row.name || '').toLowerCase().includes(query)).slice(0, 40);
        results.innerHTML = filtered.length ? filtered.map(row => `<button type="button" class="vacation-mailbox-result" data-mailbox="${esc(row.username)}"><span class="mono">${esc(row.username)}</span><span class="muted">${esc(row.name || '')}</span></button>`).join('') : `<div class="empty">${esc(t('Brak pasujących skrzynek'))}</div>`;
        results.querySelectorAll('[data-mailbox]').forEach(button => {
          button.onclick = () => finish(button.dataset.mailbox);
        });
      };
      input.oninput = () => { error.textContent = ''; render(); };
      form.onsubmit = event => {
        event.preventDefault();
        const value = input.value.trim().toLowerCase();
        const exact = mailboxes.find(row => row.username.toLowerCase() === value);
        if (exact) return finish(exact.username);
        if (filtered.length === 1) return finish(filtered[0].username);
        error.textContent = t('Wybierz istniejącą skrzynkę z listy.');
      };
      form.querySelectorAll('[data-cancel]').forEach(button => { button.onclick = () => finish(null); });
      modal.addEventListener('cancel', onCancel, { once: true });
      render();
      modal.showModal();
      input.focus();
    });
  }

  async function renderVacationEditor(mailbox, adminMode) {
    const existing = await api(`/vacation/${enc(mailbox)}`);
    const row = existing || defaultVacation(mailbox);
    row.active_from = vacationDate(row.active_from);
    row.active_until = vacationDate(row.active_until);
    const switchMailbox = adminMode ? `<button id="chooseVacationMailbox" class="btn">${icon('search')}Wybierz inną skrzynkę</button>` : '';
    content().innerHTML = pageHead('Vacation', adminMode ? mailbox : 'Automatyczna odpowiedź dla Twojej skrzynki', switchMailbox) +
      `<div class="panel panel-pad vacation-user-panel">
        <form id="vacationUserForm" class="stack-form">
          <div class="form-grid">
            ${adminMode ? `<label class="field wide"><span>Skrzynka</span><input value="${esc(mailbox)}" readonly></label>` : ''}
            <label class="field wide"><span>Temat</span><input name="subject" required maxlength="255" value="${esc(row.subject)}"></label>
            <label class="field wide"><span>Treść</span><textarea name="body" required>${esc(row.body)}</textarea></label>
            <label class="field"><span>Od</span><input name="active_from" type="date" required value="${esc(row.active_from)}"></label>
            <label class="field"><span>Do</span><input name="active_until" type="date" required value="${esc(row.active_until)}"></label>
            <label class="field"><span>Interwał odpowiedzi [s]</span><input name="interval_time" type="number" min="0" value="${number(row.interval_time)}"></label>
            <label class="field checkbox-row"><input name="active" type="checkbox" ${row.active ? 'checked' : ''}><span>Autoresponder aktywny</span></label>
          </div>
          <div class="panel-actions"><button class="btn primary" type="submit">${icon('check-circle')}Zapisz Vacation</button>${existing ? `<button id="removeUserVacation" class="btn danger" type="button">${icon('trash')}Wyłącz/usuń</button>` : ''}</div>
        </form>
      </div>`;
    document.querySelector('#chooseVacationMailbox')?.addEventListener('click', () => {
      S.cache.vacationMailbox = '';
      vacation();
    });
    document.querySelector('#vacationUserForm').onsubmit = async event => {
      event.preventDefault();
      const form = new FormData(event.target);
      const submit = event.submitter || event.target.querySelector('button[type="submit"]');
      if (submit) submit.disabled = true;
      try {
        await api(`/vacation/${enc(mailbox)}`, { method: 'PUT', body: JSON.stringify({
          email: mailbox,
          subject: form.get('subject'), body: form.get('body'),
          active_from: form.get('active_from'), active_until: form.get('active_until'),
          interval_time: number(form.get('interval_time')), active: form.get('active') === 'on',
        }) });
        showToast('Vacation zapisany');
        await renderVacationEditor(mailbox, adminMode);
      } catch (error) {
        if (submit) submit.disabled = false;
        showToast(error.message, true);
      }
    };
    document.querySelector('#removeUserVacation')?.addEventListener('click', async () => {
      if (!await confirmModal('Usuń vacation', `Wyłączyć i usunąć autoresponder dla ${mailbox}?`)) return;
      await api(`/vacation/${enc(mailbox)}`, { method: 'DELETE' });
      showToast('Vacation usunięty');
      await renderVacationEditor(mailbox, adminMode);
    });
  }

  async function vacation() {
    if (S.me.kind === 'user') {
      await renderVacationEditor(S.me.username, false);
      return;
    }

    const mailboxes = await api('/mailboxes');
    let mailbox = S.cache.vacationMailbox || '';
    if (mailbox && !mailboxes.some(row => row.username.toLowerCase() === mailbox.toLowerCase())) mailbox = '';
    if (!mailbox) mailbox = await vacationMailboxPicker(mailboxes);
    if (!mailbox) {
      content().innerHTML = pageHead('Vacation', 'Autoresponder', `<button id="chooseVacationMailbox" class="btn primary">${icon('search')}Wybierz skrzynkę</button>`) + '<div class="empty">Wybierz skrzynkę, dla której chcesz skonfigurować autoresponder.</div>';
      document.querySelector('#chooseVacationMailbox').onclick = () => vacation();
      return;
    }
    S.cache.vacationMailbox = mailbox;
    await renderVacationEditor(mailbox, true);
  }


  function sieveQuote(value) {
    return String(value ?? '').replaceAll('\\', '\\\\').replaceAll('"', '\\"').replace(/[\r\n]+/g, ' ');
  }

  function mergeSieveRequirements(source, requirements) {
    const found = new Set(requirements || []);
    const without = String(source || '').replace(/^\s*require\s+(?:\[([^\]]*)\]|"([^"]+)")\s*;\s*$/gim, (_line, list, single) => {
      const raw = single ? [`"${single}"`] : String(list || '').split(',');
      for (const item of raw) {
        const match = item.match(/"([^"]+)"/);
        if (match) found.add(match[1]);
      }
      return '';
    }).trim();
    const header = found.size ? `require [${[...found].sort().map(item => `"${sieveQuote(item)}"`).join(', ')}];` : '';
    return [header, without].filter(Boolean).join('\n\n').trim() + '\n';
  }

  function buildSieveRule(data) {
    const value = String(data.value || '').trim();
    if (!value) throw new Error(t('Wartość warunku jest wymagana'));
    const matchToken = data.match === 'is' ? ':is' : data.match === 'matches' ? ':matches' : ':contains';
    let test;
    if (data.condition === 'from') test = `address ${matchToken} "from" "${sieveQuote(value)}"`;
    else if (data.condition === 'from-domain') test = `address :domain ${matchToken} "from" "${sieveQuote(value)}"`;
    else if (data.condition === 'to') test = `address ${matchToken} ["to", "cc"] "${sieveQuote(value)}"`;
    else if (data.condition === 'subject') test = `header ${matchToken} "subject" "${sieveQuote(value)}"`;
    else {
      const header = String(data.header || '').trim();
      if (!/^[A-Za-z0-9-]+$/.test(header)) throw new Error(t('Podaj poprawną nazwę nagłówka'));
      test = `header ${matchToken} "${sieveQuote(header)}" "${sieveQuote(value)}"`;
    }
    if (data.negate) test = `not ${test}`;

    const target = String(data.target || '').trim();
    const requirements = [];
    let command;
    if (data.action === 'move') {
      if (!target) throw new Error(t('Folder docelowy jest wymagany'));
      requirements.push('fileinto'); command = `fileinto "${sieveQuote(target)}";`;
    } else if (data.action === 'copy') {
      if (!target) throw new Error(t('Folder docelowy jest wymagany'));
      requirements.push('fileinto', 'copy'); command = `fileinto :copy "${sieveQuote(target)}";`;
    } else if (data.action === 'redirect' || data.action === 'redirect-copy') {
      if (!target.includes('@')) throw new Error(t('Adres przekierowania jest wymagany'));
      if (data.action === 'redirect-copy') requirements.push('copy');
      command = `redirect${data.action === 'redirect-copy' ? ' :copy' : ''} "${sieveQuote(target)}";`;
    } else if (data.action === 'discard') command = 'discard;';
    else if (data.action === 'mark-read') { requirements.push('imap4flags'); command = 'addflag "\\\\Seen";'; }
    else command = 'keep;';

    const name = String(data.name || '').trim().replace(/[\r\n]+/g, ' ').slice(0, 80) || 'rule';
    const body = [`# PostfixAdmin-RS rule: ${name}`, `if ${test} {`, `  ${command}`, ...(data.stop ? ['  stop;'] : []), '}'].join('\n');
    return { body, requirements };
  }

  function openSieveRuleBuilder() {
    const editor = document.querySelector('#sieveSource');
    if (!editor) return;
    formModal('Nowa reguła Sieve', [
      { name: 'name', label: 'Nazwa reguły', required: true, wide: true },
      { name: 'condition', label: 'Warunek', type: 'select', options: [['from', 'Nadawca'], ['from-domain', 'Domena nadawcy'], ['to', 'Odbiorca To/Cc'], ['subject', 'Temat'], ['header', 'Własny nagłówek']] },
      { name: 'match', label: 'Dopasowanie', type: 'select', options: [['contains', 'Zawiera'], ['is', 'Jest dokładnie'], ['matches', 'Wzorzec wildcard']] },
      { name: 'value', label: 'Wartość', required: true, wide: true },
      { name: 'header', label: 'Nazwa nagłówka (dla własnego)', placeholder: 'X-Spam-Status', wide: true },
      { name: 'negate', label: 'Negacja', type: 'checkbox', help: 'Warunek NIE pasuje' },
      { name: 'action', label: 'Akcja', type: 'select', options: [['move', 'Przenieś do folderu'], ['copy', 'Kopiuj do folderu'], ['redirect', 'Przekieruj'], ['redirect-copy', 'Przekieruj kopię'], ['discard', 'Odrzuć'], ['mark-read', 'Oznacz jako przeczytane'], ['keep', 'Zostaw w INBOX']] },
      { name: 'target', label: 'Cel akcji', placeholder: 'Junk lub user@example.org', wide: true },
      { name: 'stop', label: 'Zatrzymaj dalsze reguły', type: 'checkbox', help: 'Dodaj stop; po wykonaniu akcji' },
    ], { name: '', condition: 'from', match: 'contains', value: '', header: '', negate: false, action: 'move', target: 'Junk', stop: true }, async data => {
      const rule = buildSieveRule(data);
      const current = editor.value.trim();
      editor.value = mergeSieveRequirements(`${current}${current ? '\n\n' : ''}${rule.body}\n`, rule.requirements);
      editor.focus();
      return { refresh: false, message: 'Reguła dodana do edytora — sprawdź i zapisz skrypt' };
    });
  }

  async function filters() {
    if (S.me.kind !== 'user' || !S.runtime?.sieve?.enabled) {
      content().innerHTML = pageHead('Filtry', 'ManageSieve') + '<div class="empty">ManageSieve is disabled.</div>';
      return;
    }
    const [status, result] = await Promise.all([api('/sieve/status'), api('/sieve/scripts')]);
    const scripts = result.scripts || [];
    let selected = S.cache.sieveScript;
    if (!scripts.some(script => script.name === selected)) selected = scripts.find(script => script.active)?.name || scripts[0]?.name || '';
    S.cache.sieveScript = selected;
    let current = { name: selected, content: '' };
    if (selected) current = await api(`/sieve/scripts/${enc(selected)}`);
    const activeName = scripts.find(script => script.active)?.name || '';
    const readOnly = Boolean(status.read_only);
    const actions = readOnly ? '' : `<button id="newSieve" class="btn primary">${icon('plus')}Nowy skrypt</button>${selected ? `<button id="newSieveRule" class="btn">${icon('filter')}Nowa reguła</button>` : ''}`;
    const scriptList = scripts.length ? scripts.map(script => `<button class="sieve-script ${script.name === selected ? 'selected' : ''}" data-sieve-script="${esc(script.name)}"><span>${icon('file-text')}<span class="mono">${esc(script.name)}</span></span>${script.active ? '<span class="badge ok">ACTIVE</span>' : ''}</button>`).join('') : '<div class="empty compact-empty">Brak skryptów Sieve.</div>';
    const editor = selected ? `<div class="sieve-editor-head"><div><strong class="mono">${esc(selected)}</strong>${selected === activeName ? '<span class="badge ok">ACTIVE</span>' : ''}</div><div class="actions">
        <button id="checkSieve" class="btn">${icon('check-circle')}Sprawdź</button>
        ${readOnly ? '' : `<button id="saveSieve" class="btn primary">${icon('check-circle')}Zapisz</button><button id="activateSieve" class="btn">${icon('filter')}${selected === activeName ? 'Aktywny' : 'Aktywuj'}</button><button id="renameSieve" class="btn">${icon('square-pen')}Zmień nazwę</button><button id="deleteSieve" class="btn danger">${icon('trash')}Usuń</button>`}
      </div></div><textarea id="sieveSource" class="sieve-editor" spellcheck="false">${esc(current.content)}</textarea>` : '<div class="empty sieve-empty">Utwórz skrypt, aby rozpocząć zarządzanie filtrami.</div>';
    content().innerHTML = pageHead('Filtry', 'ManageSieve — reguły po stronie serwera', actions) +
      `<div class="sieve-status"><span class="badge ok">CONNECTED</span><span>${esc(status.implementation || 'ManageSieve')}</span><span>${status.tls_mode.toUpperCase()} :${status.port}</span>${readOnly ? '<span class="badge off">READ ONLY</span>' : ''}</div>
       <div class="sieve-layout"><div class="panel sieve-list"><div class="panel-head">Skrypty</div><div class="sieve-list-body">${scriptList}</div>${activeName && !readOnly ? `<div class="sieve-list-foot"><button id="deactivateSieve" class="btn mini">Dezaktywuj wszystkie</button></div>` : ''}</div>
       <div class="panel sieve-editor-panel">${editor}</div></div>
       <div class="spacer"></div><div class="panel panel-pad"><div class="status-line">${icon('info')}<strong>Rozszerzenia serwera</strong></div><div class="sieve-capabilities">${(status.extensions || []).map(item => `<span class="badge">${esc(item)}</span>`).join('') || '<span class="muted">Brak danych.</span>'}</div></div>`;

    document.querySelectorAll('[data-sieve-script]').forEach(button => {
      button.onclick = () => { S.cache.sieveScript = button.dataset.sieveScript; filters(); };
    });
    document.querySelector('#newSieveRule')?.addEventListener('click', openSieveRuleBuilder);
    document.querySelector('#newSieve')?.addEventListener('click', async () => {
      const name = await promptModal('Nowy skrypt Sieve', 'Nazwa skryptu', 'main', { submitLabel: 'Utwórz' });
      if (!name) return;
      const template = `# PostfixAdmin-RS ManageSieve\n\nrequire [\"fileinto\"];\n\n# ${t('Dodaj reguły poniżej.')}\n`;
      await api(`/sieve/scripts/${enc(name)}`, { method: 'PUT', body: JSON.stringify({ content: template }) });
      S.cache.sieveScript = name;
      showToast('Skrypt utworzony');
      filters();
    });
    document.querySelector('#checkSieve')?.addEventListener('click', async () => {
      const validation = await api('/sieve/check', { method: 'POST', body: JSON.stringify({ content: document.querySelector('#sieveSource').value }) });
      if (validation.valid) showToast(validation.warning || 'Skrypt jest poprawny');
      else showToast(validation.error || 'Skrypt zawiera błąd', true);
    });
    document.querySelector('#saveSieve')?.addEventListener('click', async () => {
      const contentValue = document.querySelector('#sieveSource').value;
      const validation = await api('/sieve/check', { method: 'POST', body: JSON.stringify({ content: contentValue }) });
      if (!validation.valid) { showToast(validation.error || 'Skrypt zawiera błąd', true); return; }
      const result = await api(`/sieve/scripts/${enc(selected)}`, { method: 'PUT', body: JSON.stringify({ content: contentValue }) });
      showToast(result.warning || 'Skrypt zapisany');
    });
    document.querySelector('#activateSieve')?.addEventListener('click', async () => {
      if (selected === activeName) return;
      await api(`/sieve/scripts/${enc(selected)}/activate`, { method: 'POST' });
      showToast('Skrypt aktywowany');
      filters();
    });
    document.querySelector('#deactivateSieve')?.addEventListener('click', async () => {
      await api('/sieve/deactivate', { method: 'POST' });
      showToast('Skrypty dezaktywowane');
      filters();
    });
    document.querySelector('#renameSieve')?.addEventListener('click', async () => {
      const next = await promptModal('Zmień nazwę skryptu', 'Nowa nazwa', selected, { submitLabel: 'Zmień' });
      if (!next || next === selected) return;
      await api(`/sieve/scripts/${enc(selected)}/rename`, { method: 'POST', body: JSON.stringify({ new_name: next }) });
      S.cache.sieveScript = next;
      showToast('Nazwa zmieniona');
      filters();
    });
    document.querySelector('#deleteSieve')?.addEventListener('click', async () => {
      if (!await confirmModal('Usuń skrypt Sieve', `Usunąć skrypt ${selected}?`)) return;
      await api(`/sieve/scripts/${enc(selected)}`, { method: 'DELETE' });
      S.cache.sieveScript = '';
      showToast('Skrypt usunięty');
      filters();
    });
  }

  async function dkim() {
    if (S.me.kind === 'user') {
      const data = await api('/dkim/records');
      const warningHtml = (data.warnings || []).map(message => `<div class="notice warning">${esc(t(message))}</div>`).join('');
      const rows = data.records || [];
      const sourceLabel = source => source === 'rspamd' ? 'Rspamd' : 'PostfixAdmin';
      const body = rows.length
        ? table(
            ['Źródło', 'Domena', 'Selector', 'Rekord DNS', ''],
            rows.map((row, index) => `<tr data-user-dkim-row="${index}"><td><span class="badge">${esc(sourceLabel(row.source))}</span></td><td class="mono">${esc(row.domain)}</td><td>${esc(row.selector)}</td><td class="mono path-cell" title="${esc(row.record)}">${esc(row.record)}</td><td class="actions-cell">${action('Pokaż')}</td></tr>`)
          )
        : '<div class="empty">Brak skonfigurowanego rekordu DKIM dla tej domeny.</div>';
      content().innerHTML = pageHead('DKIM', 'Rekordy DNS DKIM dla Twojej domeny — tylko do odczytu') + warningHtml + body;
      rows.forEach((row, index) => {
        document.querySelectorAll(`[data-user-dkim-row="${index}"] [data-act="Pokaż"]`).forEach(button => {
          button.onclick = () => textModal(row.name, row.record);
        });
      });
      return;
    }

    const paEnabled = Boolean(S.features.dkim);
    const rspamdEnabled = Boolean(S.runtime?.rspamd_dkim?.enabled);
    const available = [paEnabled ? 'postfixadmin' : null, rspamdEnabled ? 'rspamd' : null].filter(Boolean);
    if (!available.length) {
      content().innerHTML = pageHead('DKIM', 'Zarządzanie kluczami DKIM') + '<div class="empty">DKIM is disabled.</div>';
      return;
    }
    const configuredDefault = S.runtime?.dkim?.default_backend || 'postfixadmin';
    const selected = available.includes(S.cache.dkimBackend) ? S.cache.dkimBackend : (available.includes(configuredDefault) ? configuredDefault : available[0]);
    S.cache.dkimBackend = selected;

    let keys = [];
    let signing = [];
    let rspamd = null;
    if (selected === 'postfixadmin') {
      [keys, signing] = await Promise.all([api('/dkim/keys'), api('/dkim/signing')]);
    } else {
      rspamd = await api('/rspamd-dkim');
    }

    const backendTabs = `<div class="backend-tabs">${available.map(backend => {
      const label = backend === 'postfixadmin' ? 'PostfixAdmin DKIM' : 'Rspamd DKIM';
      const iconName = backend === 'postfixadmin' ? 'shield-alert' : 'package';
      return `<button class="backend-tab ${selected === backend ? 'active' : ''}" data-dkim-backend="${backend}">${icon(iconName)}<span>${esc(t(label))}</span></button>`;
    }).join('')}</div>`;

    const headActions = selected === 'postfixadmin'
      ? `<button id="addDkim" class="btn primary">${icon('plus')}Klucz DKIM</button><button id="addSigning" class="btn">${icon('link')}Mapowanie</button>`
      : `<button id="addRspamdDkim" class="btn primary">${icon('plus')}Klucz Rspamd</button><button id="adoptRspamdDkim" class="btn">${icon('link')}Podepnij klucz</button>`;

    let html = pageHead('DKIM', selected === 'postfixadmin' ? 'Klucze i mapowania przechowywane w bazie PostfixAdmin' : 'Klucze podpisujące hosta zarządzane przez Rspamd', headActions) + backendTabs;

    if (selected === 'postfixadmin') {
      html += `<div class="backend-info"><div>${icon('shield-alert')}<strong>PostfixAdmin DKIM</strong></div><span>${esc(t('Konfigurowalny backend oparty o tabele DKIM PostfixAdmin.'))}</span></div>`;
      html += table(
        ['ID', 'Domena', 'Selector', 'Opis', 'Public key', ''],
        keys.map((row, index) => `<tr data-row="${index}"><td>${row.id}</td><td>${esc(row.domain_name)}</td><td>${esc(row.selector)}</td><td>${esc(row.description)}</td><td class="mono">${esc((row.public_key || '').slice(0, 54))}${row.public_key?.length > 54 ? '…' : ''}</td><td class="actions-cell">${action('DNS')}${action('Edytuj')}${action('Usuń', true)}</td></tr>`)
      );
      html += '<div class="section-title">PostfixAdmin DKIM signing</div>' + table(
        ['Autor', 'Domena klucza', 'Selector', 'Opis', ''],
        signing.map((row, index) => `<tr data-sign-row="${index}"><td class="mono">${esc(row.author)}</td><td>${esc(row.domain_name)}</td><td>${esc(row.selector)}</td><td>${esc(row.description)}</td><td class="actions-cell">${action('Edytuj map.')}${action('Usuń map.', true)}</td></tr>`)
      );
    } else if (rspamd) {
      const statusBadge = rspamd.configured ? '<span class="badge ok">MAPY AKTYWNE</span>' : '<span class="badge">NIESKONFIGUROWANE</span>';
      const hostActions = S.me.role === 'global_admin'
        ? `<button id="rspamdConfigure" class="btn">${icon('settings')}Skonfiguruj mapy</button><button id="rspamdImport" class="btn">${icon('download')}Importuj istniejące domain{}</button><button id="rspamdTest" class="btn">${icon('check-circle')}Test config</button>${rspamd.reload_available ? `<button id="rspamdReload" class="btn">${icon('refresh-cw')}Reload Rspamd</button>` : ''}`
        : '';
      const legacyWarning = rspamd.legacy_domains?.length
        ? `<div class="notice warning">Legacy domain{}: ${esc(rspamd.legacy_domains.join(', '))}. Najpierw użyj importu, aby mapy mogły bezpiecznie sterować tymi domenami.</div>`
        : '';
      html += `<div class="panel panel-pad"><div class="status-line">${statusBadge}<span class="mono">${esc(rspamd.signing_config)}</span></div>
          <p class="muted">Klucze: ${esc(rspamd.key_dir)}<br>selector map: ${esc(rspamd.selector_map)}<br>path map: ${esc(rspamd.path_map)}</p>
          ${legacyWarning}<div class="panel-actions">${hostActions}</div></div><div class="spacer"></div>`;
      html += table(
        ['Domena', 'Selector', 'Private key', 'Plik', 'DNS', ''],
        rspamd.entries.map((row, index) => `<tr data-rspamd-row="${index}"><td class="mono">${esc(row.domain)}</td><td>${esc(row.selector)}</td><td class="mono path-cell" title="${esc(row.private_path)}">${esc(row.private_path)}</td><td>${row.private_exists ? '<span class="badge ok">OK</span>' : '<span class="badge">BRAK</span>'}</td><td>${row.dns_record ? '<span class="badge ok">TXT</span>' : '—'}</td><td class="actions-cell">${row.dns_record ? action('DNS') : ''}${action('Odłącz')}${action('Usuń plik', true)}</td></tr>`)
      );
    }

    content().innerHTML = html;
    document.querySelectorAll('[data-dkim-backend]').forEach(button => {
      button.onclick = () => { S.cache.dkimBackend = button.dataset.dkimBackend; dkim(); };
    });

    if (selected === 'postfixadmin') {
      document.querySelector('#addDkim').onclick = () => dkimKeyForm();
      document.querySelector('#addSigning').onclick = () => dkimSigningForm(null, keys);
      bind(keys, {
        DNS: row => {
          const body = String(row.public_key || '').split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('-----BEGIN') && !line.startsWith('-----END')).join('');
          const value = /v=DKIM1/i.test(row.public_key || '') ? String(row.public_key).trim() : `v=DKIM1; k=rsa; p=${body}`;
          textModal(`${row.selector}._domainkey.${row.domain_name}`, `${row.selector}._domainkey.${row.domain_name} IN TXT "${value.replaceAll('"', '\\"')}"`);
        },
        Edytuj: row => dkimKeyForm(row),
        Usuń: async row => {
          if (await confirmModal('Usuń klucz DKIM', `Usunąć klucz ${row.domain_name}:${row.selector}?`)) {
            await api(`/dkim/keys/${row.id}`, { method: 'DELETE' });
            dkim();
          }
        },
      });
      signing.forEach((row, index) => {
        document.querySelectorAll(`[data-sign-row="${index}"] [data-act="Edytuj map."]`).forEach(button => { button.onclick = () => dkimSigningForm(row, keys); });
        document.querySelectorAll(`[data-sign-row="${index}"] [data-act="Usuń map."]`).forEach(button => {
          button.onclick = async () => {
            if (!await confirmModal('Usuń mapowanie DKIM', `Usunąć mapowanie dla ${row.author}?`)) return;
            await api(`/dkim/signing/${row.id}`, { method: 'DELETE' });
            dkim();
          };
        });
      });
      return;
    }

    document.querySelector('#addRspamdDkim').onclick = () => rspamdDkimGenerateForm(rspamd);
    document.querySelector('#adoptRspamdDkim').onclick = () => rspamdDkimAdoptForm(rspamd);
    const configure = document.querySelector('#rspamdConfigure');
    if (configure) configure.onclick = async () => {
      try { const result = await api('/rspamd-dkim/configure', { method: 'POST' }); showToast(result.reload === 'reload command not configured' ? 'Mapy skonfigurowane; wykonaj jednorazowy reload Rspamd.' : 'Mapy Rspamd skonfigurowane'); dkim(); }
      catch (error) { showToast(error.message, true); }
    };
    const importLegacy = document.querySelector('#rspamdImport');
    if (importLegacy) importLegacy.onclick = async () => {
      if (!await confirmModal('Import Rspamd DKIM', 'Przenieść poprawne wpisy domain { path/selector } do zarządzanych map? Powstanie kopia konfiguracji, zaimportowane stare bloki zostaną usunięte, a przy błędzie configtest nastąpi rollback.')) return;
      try {
        const result = await api('/rspamd-dkim/import-legacy', { method: 'POST', body: JSON.stringify({ reload: true }) });
        const details = [t(`Zaimportowano: ${result.imported.length}`), t(`Pominięto: ${result.skipped.length}`), result.backup ? `Backup: ${result.backup}` : '', ...result.skipped].filter(Boolean).join('\n');
        textModal('Import DKIM', details, { copy: false });
        dkim();
      } catch (error) { showToast(error.message, true); }
    };
    const test = document.querySelector('#rspamdTest');
    if (test) test.onclick = async () => {
      try { const result = await api('/rspamd-dkim/test'); textModal('rspamadm configtest', result.output || 'OK', { copy: false }); }
      catch (error) { showToast(error.message, true); }
    };
    const reload = document.querySelector('#rspamdReload');
    if (reload) reload.onclick = async () => {
      try { const result = await api('/rspamd-dkim/reload', { method: 'POST' }); showToast(result.reload || 'Rspamd przeładowany'); }
      catch (error) { showToast(error.message, true); }
    };
    rspamd.entries.forEach((row, index) => {
      const scope = `[data-rspamd-row="${index}"]`;
      document.querySelectorAll(`${scope} [data-act="DNS"]`).forEach(button => { button.onclick = () => textModal(`${row.selector}._domainkey.${row.domain}`, row.dns_record); });
      document.querySelectorAll(`${scope} [data-act="Odłącz"]`).forEach(button => {
        button.onclick = async () => {
          if (!await confirmModal('Odłącz DKIM', `Usunąć ${row.domain} z map Rspamd? Plik klucza zostanie na dysku.`)) return;
          await api(`/rspamd-dkim/${enc(row.domain)}`, { method: 'DELETE' });
          showToast('Domena odłączona od map Rspamd');
          dkim();
        };
      });
      document.querySelectorAll(`${scope} [data-act="Usuń plik"]`).forEach(button => {
        button.onclick = async () => {
          if (!await confirmModal('Usuń klucz Rspamd', `Usunąć mapowanie i prywatny klucz ${row.domain}:${row.selector} z dysku?`)) return;
          await api(`/rspamd-dkim/${enc(row.domain)}/purge`, { method: 'POST', body: JSON.stringify({ reload: true }) });
          showToast('Klucz Rspamd usunięty');
          dkim();
        };
      });
    });
  }

  function rspamdDkimGenerateForm(status) {
    const domain = (S.me.domains || []).find(item => item !== 'ALL') || '';
    formModal('Nowy klucz DKIM Rspamd', [
      { name: 'domain', label: 'Domena', required: true },
      { name: 'selector', label: 'Selector', required: true },
      { name: 'bits', label: 'RSA bits', type: 'select', options: [['2048', '2048'], ['3072', '3072'], ['4096', '4096']] },
      { name: 'replace', label: 'Zastąp istniejące mapowanie', type: 'checkbox', help: 'Używaj dopiero po przygotowaniu nowego rekordu DNS.' },
      { name: 'reload', label: 'Reload po zapisie', type: 'checkbox', help: 'Uruchom skonfigurowane polecenie reload Rspamd.' },
    ], { domain, selector: status.default_selector || 'mail', bits: String(status.key_bits || 2048), replace: false, reload: true }, async data => {
      const result = await api('/rspamd-dkim/generate', { method: 'POST', body: JSON.stringify({ ...data, bits: number(data.bits) }) });
      showToast('Klucz wygenerowany. Opublikuj rekord DNS.');
      setTimeout(() => textModal(`${result.selector}._domainkey.${result.domain}`, result.dns_record), 0);
    });
  }

  function rspamdDkimAdoptForm(status) {
    const domain = (S.me.domains || []).find(item => item !== 'ALL') || '';
    formModal('Podepnij istniejący klucz Rspamd', [
      { name: 'domain', label: 'Domena', required: true },
      { name: 'selector', label: 'Selector', required: true },
      { name: 'private_path', label: 'Ścieżka private key', required: true, wide: true, placeholder: `${status.key_dir}/example.org/mail.private` },
      { name: 'reload', label: 'Reload po zapisie', type: 'checkbox', help: 'Uruchom skonfigurowane polecenie reload Rspamd.' },
    ], { domain, selector: status.default_selector || 'mail', private_path: '', reload: true }, async data => {
      await api('/rspamd-dkim/adopt', { method: 'POST', body: JSON.stringify(data) });
    });
  }

  function dkimKeyForm(row = {}) {
    formModal(row.id ? 'Edytuj klucz DKIM' : 'Nowy klucz DKIM', [
      { name: 'domain_name', label: 'Domena', required: true },
      { name: 'selector', label: 'Selector', required: true },
      { name: 'description', label: 'Opis', wide: true },
      { name: 'private_key', label: row.id ? 'Nowy private key (puste = zachowaj)' : 'Private key (puste = wygeneruj)', type: 'textarea', wide: true },
      { name: 'public_key', label: row.id ? 'Nowy public key (puste = zachowaj)' : 'Public key (puste = wygeneruj)', type: 'textarea', wide: true },
    ], { domain_name: row.domain_name || '', selector: row.selector || 'default', description: row.description || '', private_key: '', public_key: row.id ? '' : '' }, async data => {
      const body = { ...data, id: row.id || null, private_key: data.private_key || null, public_key: data.public_key || null };
      await api(row.id ? `/dkim/keys/${row.id}` : '/dkim/keys', { method: row.id ? 'PUT' : 'POST', body: JSON.stringify(body) });
    });
  }

  function dkimSigningForm(row, keys) {
    if (!keys.length) {
      showToast('Najpierw utwórz klucz DKIM.', true);
      return;
    }
    formModal(row ? 'Edytuj mapowanie DKIM' : 'Nowe mapowanie DKIM', [
      { name: 'author', label: 'Autor (domena lub e-mail)', required: true },
      { name: 'dkim_id', label: 'Klucz', type: 'select', options: keys.map(key => [String(key.id), `${key.domain_name} / ${key.selector}`]) },
    ], { author: row?.author || '', dkim_id: String(row?.dkim_id || keys[0].id) }, async data => {
      const body = { id: row?.id || null, author: data.author, dkim_id: number(data.dkim_id) };
      await api(row ? `/dkim/signing/${row.id}` : '/dkim/signing', { method: row ? 'PUT' : 'POST', body: JSON.stringify(body) });
    });
  }

  async function logs() {
    const rows = await api('/logs?limit=500');
    content().innerHTML = pageHead('Logi', 'Audyt zmian zgodny z tabelą log PostfixAdmin') + table(
      ['Czas', 'Użytkownik', 'Domena', 'Akcja', 'Dane'],
      rows.map(row => `<tr><td class="mono">${esc(row.timestamp)}</td><td>${esc(row.username)}</td><td>${esc(row.domain)}</td><td>${esc(row.action)}</td><td>${esc(row.data)}</td></tr>`)
    );
  }

  async function mail() {
    const canBroadcast = S.me.role === 'global_admin' || S.features.sendmail_all_admins;
    const domains = canBroadcast ? await api('/domains') : [];
    content().innerHTML = pageHead('Wiadomości', 'Sendmail i broadcast przez skonfigurowany SMTP') +
      `<div class="two-col">
        <div class="panel panel-pad"><h3>Wyślij wiadomość</h3><form id="sendForm" class="stack-form">
          <label class="field"><span>Do</span><input name="to" type="email" required></label>
          <label class="field"><span>Temat</span><input name="subject" required></label>
          <label class="field"><span>Treść</span><textarea name="body" required></textarea></label>
          <div><button class="btn primary">${icon('send')}Wyślij</button></div>
        </form></div>
        ${canBroadcast ? `<div class="panel panel-pad"><h3>Broadcast</h3><form id="broadcastForm" class="stack-form">
          <label class="field"><span>Nazwa nadawcy</span><input name="name" value="Postmaster" required></label>
          <label class="field"><span>Temat</span><input name="subject" required></label>
          <label class="field"><span>Domeny (po przecinku)</span><input name="domains" placeholder="${esc(domains.slice(0, 3).map(item => item.domain).join(', '))}" required></label>
          <label class="field"><span>Treść</span><textarea name="message" required></textarea></label>
          <label class="field checkbox-row"><input name="mailboxes_only" type="checkbox"><span>Tylko skrzynki, bez celów aliasów</span></label>
          <div><button class="btn primary">${icon('send')}Broadcast</button></div>
        </form></div>` : ''}
      </div>`;
    document.querySelector('#sendForm').onsubmit = async event => {
      event.preventDefault();
      const data = Object.fromEntries(new FormData(event.target));
      try {
        await api('/mail/send', { method: 'POST', body: JSON.stringify(data) });
        showToast('Wysłano');
      } catch (error) { showToast(error.message, true); }
    };
    const broadcast = document.querySelector('#broadcastForm');
    if (broadcast) broadcast.onsubmit = async event => {
      event.preventDefault();
      const fd = new FormData(event.target);
      const body = {
        name: fd.get('name'), subject: fd.get('subject'), message: fd.get('message'),
        domains: splitList(fd.get('domains')), mailboxes_only: fd.get('mailboxes_only') === 'on',
      };
      try {
        const result = await api('/mail/broadcast', { method: 'POST', body: JSON.stringify(body) });
        showToast(`Broadcast: wysłano ${result.sent}, błędy ${result.failed}`, result.failed > 0);
      } catch (error) { showToast(error.message, true); }
    };
  }

  async function security() {
    const appPasswords = S.features.app_passwords ? await api('/security/app-passwords') : [];
    const exceptions = S.features.totp ? await api('/security/totp-exceptions') : [];
    const appPasswordSection = S.features.app_passwords ? `<div class="section-title">Application passwords</div>${table(['ID', 'Konto', 'Opis', ''], appPasswords.map((row, index) => `<tr data-app-row="${index}"><td>${row.id}</td><td>${esc(row.username)}</td><td>${esc(row.description)}</td><td class="actions-cell">${action('Usuń app', true)}</td></tr>`))}` : '';
    const exceptionSection = S.features.totp ? `<div class="section-title">Wyjątki TOTP</div>${table(['IP', 'Konto', 'Opis', ''], exceptions.map((row, index) => `<tr data-ex-row="${index}"><td class="mono">${esc(row.ip)}</td><td>${esc(row.username || '*')}</td><td>${esc(row.description)}</td><td class="actions-cell">${action('Usuń wyjątek', true)}</td></tr>`))}` : '';
    content().innerHTML = pageHead('Bezpieczeństwo', 'Hasło, TOTP i application passwords') +
      `<div class="two-col security-grid">
        <div class="panel panel-pad"><h3>Zmiana hasła</h3><form id="passwordForm" class="stack-form">
          <label class="field"><span>Obecne hasło</span><input name="current_password" type="password" autocomplete="current-password" required></label>
          <label class="field"><span>Nowe hasło</span><input name="new_password" type="password" autocomplete="new-password" required></label>
          <label class="field"><span>Powtórz nowe hasło</span><input name="confirm_password" type="password" autocomplete="new-password" required></label>
          <div><button class="btn primary" type="submit">${icon('shield-alert')}Zmień hasło</button></div>
        </form></div>
        <div class="panel panel-pad"><h3>Dodatkowe zabezpieczenia</h3><div class="actions security-actions">
          ${S.features.totp ? '<button id="totpBtn" class="btn">Skonfiguruj TOTP</button><button id="totpOffBtn" class="btn danger">Wyłącz TOTP</button><button id="totpExceptionBtn" class="btn">Dodaj wyjątek TOTP</button>' : '<span class="muted">TOTP jest wyłączone w konfiguracji.</span>'}
          ${S.features.app_passwords && S.me.kind === 'user' ? '<button id="appPasswordBtn" class="btn">Nowe application password</button>' : ''}
        </div></div>
      </div>` + exceptionSection + appPasswordSection;

    document.querySelector('#passwordForm').onsubmit = async event => {
      event.preventDefault();
      const form = new FormData(event.target);
      const current = String(form.get('current_password') || '');
      const next = String(form.get('new_password') || '');
      const confirm = String(form.get('confirm_password') || '');
      if (next !== confirm) { showToast('Nowe hasła nie są identyczne', true); return; }
      const submit = event.target.querySelector('button[type="submit"]');
      submit.disabled = true;
      try {
        await api('/security/password', { method: 'POST', body: JSON.stringify({ current_password: current, new_password: next }) });
        event.target.reset();
        showToast('Hasło zostało zmienione');
      } catch (error) { showToast(error.message, true); }
      finally { submit.disabled = false; }
    };

    const totp = document.querySelector('#totpBtn');
    if (totp) totp.onclick = async () => {
      try {
        const setup = await api('/security/totp/setup', { method: 'POST' });
        formModal('Potwierdź TOTP', [
          { name: 'secret_show', label: 'Sekret', wide: true, readonly: true },
          { name: 'uri_show', label: 'URI dla aplikacji', wide: true, readonly: true },
          { name: 'code', label: 'Kod 6-cyfrowy', required: true, autocomplete: 'one-time-code' },
          { name: 'current_password', label: 'Obecne hasło', type: 'password', required: true },
        ], { secret_show: setup.secret, uri_show: setup.otpauth_uri }, async data => {
          await api('/security/totp/confirm', { method: 'POST', body: JSON.stringify({ secret: setup.secret, code: data.code, current_password: data.current_password }) });
        });
      } catch (error) { showToast(error.message, true); }
    };

    const totpOff = document.querySelector('#totpOffBtn');
    if (totpOff) totpOff.onclick = () => formModal('Wyłącz TOTP', [
      { name: 'current_password', label: 'Obecne hasło', type: 'password', required: true },
    ], {}, async data => { await api('/security/totp', { method: 'DELETE', body: JSON.stringify(data) }); });

    const addException = document.querySelector('#totpExceptionBtn');
    if (addException) addException.onclick = () => formModal('Wyjątek TOTP', [
      { name: 'ip', label: 'Adres IP', required: true },
      ...(S.me.role === 'global_admin' ? [{ name: 'username', label: 'Konto (opcjonalnie)' }] : []),
      { name: 'description', label: 'Opis', wide: true },
    ], {}, async data => {
      await api('/security/totp-exceptions', { method: 'POST', body: JSON.stringify({ ip: data.ip, username: data.username || null, description: data.description }) });
    });

    const addApp = document.querySelector('#appPasswordBtn');
    if (addApp) addApp.onclick = () => formModal('Application password', [
      { name: 'description', label: 'Opis', required: true },
      { name: 'password', label: 'Nowe hasło aplikacyjne', type: 'password', required: true },
      { name: 'current_password', label: 'Obecne hasło konta', type: 'password', required: true },
    ], {}, async data => { await api('/security/app-passwords', { method: 'POST', body: JSON.stringify(data) }); });

    exceptions.forEach((row, index) => {
      document.querySelectorAll(`[data-ex-row="${index}"] [data-act="Usuń wyjątek"]`).forEach(button => {
        button.onclick = async () => { if (!await confirmModal('Usuń wyjątek TOTP', `Usunąć wyjątek ${row.ip}?`)) return; await api(`/security/totp-exceptions/${row.id}`, { method: 'DELETE' }); security(); };
      });
    });
    appPasswords.forEach((row, index) => {
      document.querySelectorAll(`[data-app-row="${index}"] [data-act="Usuń app"]`).forEach(button => {
        button.onclick = async () => { if (!await confirmModal('Usuń application password', `Usunąć application password: ${row.description}?`)) return; await api(`/security/app-passwords/${row.id}`, { method: 'DELETE' }); security(); };
      });
    });
  }

  async function system() {
    const [schema, runtime] = await Promise.all([api('/system/schema'), api('/system/features')]);
    content().innerHTML = pageHead('System', 'Zgodność schematu i konfiguracja runtime', S.features.backup ? `<a class="btn" href="api/backup">${icon('download')}Backup DB</a>` : '') +
      `<div class="cards">
        <div class="card"><div class="k">Schema</div><div class="v small-value">${schema.ok ? 'OK' : 'UWAGI'}</div></div>
        <div class="card"><div class="k">Backend</div><div class="v small-value">${esc(schema.database_backend)}</div></div>
        <div class="card"><div class="k">Tryb DB</div><div class="v small-value">${runtime.development_mock ? 'DEV MOCK' : 'LIVE'}</div></div>
        <div class="card"><div class="k">Hasła</div><div class="v small-value">${esc(runtime.password.configured)}</div></div>
        <div class="card"><div class="k">Wersja</div><div class="v small-value">${esc(runtime.version)}</div></div>
      </div><div class="spacer"></div>
      <div class="panel"><div class="panel-head">Ostrzeżenia schematu</div>${schema.warnings.length ? `<div class="codebox panel-margin">${esc(schema.warnings.join('\n'))}</div>` : '<div class="empty">Brak ostrzeżeń.</div>'}</div>
      <div class="spacer"></div>
      <div class="panel"><div class="panel-head">Kompatybilne schematy haseł</div><div class="codebox panel-margin">${esc(runtime.password.supported.join('\n'))}</div></div>`;
  }

  window.PAGES = { overview, domains, domain: domainWorkspace, mailboxes, aliases, admins, fetchmail, vacation, filters, dkim, logs, mail, security, system };
})();
