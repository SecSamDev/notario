// Copy buttons on <pre> blocks and elements with data-copy.
document.addEventListener('DOMContentLoaded', () => {
  for (const pre of document.querySelectorAll('pre')) {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'copy secondary'; b.textContent = 'Copy';
    b.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText((pre.querySelector('code') || pre).innerText.trim()); b.textContent = 'Copied'; }
      catch { b.textContent = 'Select & copy'; }
      setTimeout(() => (b.textContent = 'Copy'), 1500);
    });
    pre.appendChild(b);
  }
  for (const f of document.querySelectorAll('form[data-confirm]')) {
    f.addEventListener('submit', (e) => { if (!confirm(f.dataset.confirm)) e.preventDefault(); });
  }
  const mode = document.querySelectorAll('input[name=mode]');
  const sync = () => {
    const csr = document.querySelector('input[name=mode][value=csr]')?.checked;
    document.querySelectorAll('[data-mode=csr]').forEach((el) => (el.hidden = !csr));
    document.querySelectorAll('[data-mode=generate]').forEach((el) => (el.hidden = csr));
  };
  mode.forEach((m) => m.addEventListener('change', sync));
  if (mode.length) sync();
  // Token form: show the date field only for "On a date…"; "Everything" overrides single scopes.
  const expiry = document.querySelector('select[data-expiry]');
  const syncExpiry = () => document.querySelectorAll('[data-expiry-date]').forEach((el) => (el.hidden = expiry.value !== 'date'));
  if (expiry) { expiry.addEventListener('change', syncExpiry); syncExpiry(); }
  const all = document.querySelector('input[data-all-scopes]');
  const syncScopes = () => document.querySelectorAll('[data-scope] input').forEach((el) => (el.disabled = all.checked));
  if (all) { all.addEventListener('change', syncScopes); syncScopes(); }
});
