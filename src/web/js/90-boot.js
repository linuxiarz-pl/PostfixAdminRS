(() => {
  'use strict';
  window.PA_RS = { version: document.querySelector('meta[name="pa-rs-version"]')?.content || '' };
  try {
    document.documentElement.dataset.look = localStorage.getItem('pa_look') === 'classic' ? 'classic' : 'register';
    const saved = localStorage.getItem('pa_theme');
    if (saved) document.documentElement.dataset.theme = saved;
    else if (window.matchMedia?.('(prefers-color-scheme: light)').matches) document.documentElement.dataset.theme = 'light';
  } catch { /* storage unavailable */ }
  async function boot() {
    await window.UI.initLanguage();
    try { await window.UI.bootAuthed(); } catch { window.UI.loginView(); }
  }
  boot();
})();
