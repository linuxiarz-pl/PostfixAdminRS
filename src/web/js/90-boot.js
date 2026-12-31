(() => {
  'use strict';
  window.PA_RS = { version: document.querySelector('meta[name="pa-rs-version"]')?.content || '' };
  try {
    localStorage.removeItem('pa_look');
    // Dark unless the light theme was picked with the button.
    const saved = localStorage.getItem('pa_theme');
    if (saved) document.documentElement.dataset.theme = saved;
  } catch { /* storage unavailable */ }
  async function boot() {
    await window.UI.initLanguage();
    try { await window.UI.bootAuthed(); } catch { window.UI.loginView(); }
  }
  boot();
})();
