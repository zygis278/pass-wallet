'use strict';

/*
 * Vault: a tiny offline password-notes app.
 *
 * Security model
 *  - The master password is never stored. It is stretched with PBKDF2-SHA256
 *    (600,000 iterations, random 16-byte salt) into a 256-bit AES-GCM key.
 *  - All notes are kept as ONE encrypted record in IndexedDB on this device.
 *    A wrong password simply fails AES-GCM authentication.
 *  - The key is a non-extractable CryptoKey held only in memory while unlocked.
 *  - Nothing is ever sent over the network.
 */

const APP_VERSION = '1.0.0';
const FORMAT = 'vault-v1';
const PBKDF2_ITERATIONS = 600000;
const AUTOLOCK_BACKGROUND_MS = 30 * 1000;
const AUTOLOCK_IDLE_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 60 * 1000;
const MIN_PASSWORD_LENGTH = 8;

const enc = new TextEncoder();
const dec = new TextDecoder();
const AAD = enc.encode(FORMAT);

const $ = (id) => document.getElementById(id);

/* ---------------- base64 ---------------- */

function toB64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromB64(str) {
  const s = atob(str);
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return bytes;
}

/* ---------------- IndexedDB (tiny key/value store) ---------------- */

const DB_NAME = 'vault';
const STORE = 'kv';
let dbPromise = null;

function openDb() {
  if (!dbPromise) {
    dbPromise = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    dbPromise.catch(() => { dbPromise = null; });
  }
  return dbPromise;
}

async function dbTx(mode, fn) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const result = fn(tx.objectStore(STORE));
    tx.oncomplete = () => resolve(result && 'result' in result ? result.result : undefined);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}

const dbGet = (key) => dbTx('readonly', (s) => s.get(key));
const dbSet = (key, value) => dbTx('readwrite', (s) => { s.put(value, key); });
const dbDel = (key) => dbTx('readwrite', (s) => { s.delete(key); });

/* ---------------- crypto ---------------- */

async function deriveKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function newKdf() {
  return {
    name: 'PBKDF2',
    hash: 'SHA-256',
    iterations: PBKDF2_ITERATIONS,
    salt: toB64(crypto.getRandomValues(new Uint8Array(16))),
  };
}

async function encryptVault(key, kdf, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: AAD },
    key,
    enc.encode(JSON.stringify(payload))
  );
  return { format: FORMAT, kdf, iv: toB64(iv), data: toB64(ct) };
}

function isValidBlob(b) {
  return !!b && typeof b === 'object' && b.format === FORMAT &&
    b.kdf && b.kdf.name === 'PBKDF2' && b.kdf.hash === 'SHA-256' &&
    Number.isInteger(b.kdf.iterations) && b.kdf.iterations >= 100000 && b.kdf.iterations <= 10000000 &&
    typeof b.kdf.salt === 'string' && typeof b.iv === 'string' && typeof b.data === 'string';
}

/** Returns { key, payload } or null if the password is wrong. */
async function openBlob(password, blob) {
  if (!isValidBlob(blob)) throw new Error('This is not a Vault file.');
  const key = await deriveKey(password, fromB64(blob.kdf.salt), blob.kdf.iterations);
  let plain;
  try {
    plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(blob.iv), additionalData: AAD },
      key,
      fromB64(blob.data)
    );
  } catch {
    return null;
  }
  const payload = JSON.parse(dec.decode(plain));
  if (!payload || !Array.isArray(payload.notes)) throw new Error('The vault data is damaged.');
  return { key, payload };
}

/* ---------------- state ---------------- */

const state = {
  key: null,        // CryptoKey while unlocked
  kdf: null,
  notes: [],
  currentId: null,
  editingId: null,
  revealed: false,
  hiddenAt: null,
  lastActivity: Date.now(),
};

const isUnlocked = () => state.key !== null;

async function persist() {
  const blob = await encryptVault(state.key, state.kdf, { notes: state.notes });
  await dbSet('vault', blob);
}

function newId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
}

function findNote(id) {
  return state.notes.find((n) => n.id === id) || null;
}

/* ---------------- UI helpers ---------------- */

const SCREENS = ['setup', 'unlock', 'list', 'view', 'edit', 'settings', 'error'];

function show(name) {
  for (const s of SCREENS) $('screen-' + s).hidden = s !== name;
  window.scrollTo(0, 0);
}

let toastTimer = null;
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 2600);
}

function setBusy(button, busy, busyText) {
  if (busy) {
    button.dataset.label = button.textContent;
    button.textContent = busyText;
    button.disabled = true;
  } else {
    button.textContent = button.dataset.label || button.textContent;
    button.disabled = false;
  }
}

function clearFields(...ids) {
  for (const id of ids) $(id).value = '';
}

function fatal(err) {
  console.error(err);
  $('fatal-error').textContent = (err && err.message) || String(err);
  show('error');
}

/* ---------------- setup / unlock / lock ---------------- */

async function createVault(e) {
  e.preventDefault();
  const pw = $('setup-pw').value;
  const pw2 = $('setup-pw2').value;
  const err = $('setup-error');
  err.textContent = '';
  if (pw.length < MIN_PASSWORD_LENGTH) { err.textContent = `Use at least ${MIN_PASSWORD_LENGTH} characters.`; return; }
  if (pw !== pw2) { err.textContent = 'The two passwords do not match.'; return; }
  if (!$('setup-ack').checked) { err.textContent = 'Please tick the box to confirm you understand.'; return; }

  const btn = $('setup-btn');
  setBusy(btn, true, 'Creating…');
  try {
    const kdf = newKdf();
    state.key = await deriveKey(pw, fromB64(kdf.salt), kdf.iterations);
    state.kdf = kdf;
    state.notes = [];
    await persist();
    clearFields('setup-pw', 'setup-pw2');
    $('setup-ack').checked = false;
    requestPersistentStorage();
    touch();
    renderList();
    show('list');
  } catch (ex) {
    state.key = null;
    err.textContent = 'Could not create the vault: ' + ex.message;
  } finally {
    setBusy(btn, false);
  }
}

async function unlock(e) {
  e.preventDefault();
  const pw = $('unlock-pw').value;
  const err = $('unlock-error');
  err.textContent = '';
  if (!pw) return;
  const btn = $('unlock-btn');
  setBusy(btn, true, 'Unlocking…');
  try {
    const blob = await dbGet('vault');
    if (!blob) { show('setup'); return; }
    const res = await openBlob(pw, blob);
    if (!res) {
      err.textContent = 'Wrong master password.';
      $('unlock-pw').select();
      return;
    }
    state.key = res.key;
    state.kdf = blob.kdf;
    state.notes = res.payload.notes;
    clearFields('unlock-pw');
    touch();
    renderList();
    show('list');
  } catch (ex) {
    err.textContent = ex.message;
  } finally {
    setBusy(btn, false);
  }
}

function lock() {
  state.key = null;
  state.kdf = null;
  state.notes = [];
  state.currentId = null;
  state.editingId = null;
  state.revealed = false;
  // Wipe anything sensitive from the page.
  $('note-list').replaceChildren();
  $('view-title').textContent = '';
  $('view-secret').textContent = '';
  $('view-desc').textContent = '';
  clearFields('edit-title', 'edit-secret', 'edit-desc', 'search', 'import-pw', 'import-file',
    'pw-current', 'pw-new', 'pw-new2', 'unlock-pw');
  for (const id of ['unlock-error', 'edit-error', 'import-error', 'pw-error']) $(id).textContent = '';
  show('unlock');
}

/* ---------------- list ---------------- */

function renderList() {
  const q = $('search').value.trim().toLowerCase();
  const ul = $('note-list');
  ul.replaceChildren();
  const notes = state.notes
    .filter((n) => !q || n.title.toLowerCase().includes(q) || (n.desc || '').toLowerCase().includes(q))
    .sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: 'base' }));

  for (const n of notes) {
    const li = document.createElement('li');
    const b = document.createElement('button');
    b.type = 'button';
    const t = document.createElement('span');
    t.className = 't';
    t.textContent = n.title || '(untitled)';
    b.append(t);
    if (n.desc) {
      const d = document.createElement('span');
      d.className = 'd';
      d.textContent = n.desc.split('\n')[0];
      b.append(d);
    }
    b.addEventListener('click', () => openNote(n.id));
    li.append(b);
    ul.append(li);
  }
  $('list-empty').hidden = state.notes.length > 0;
}

/* ---------------- view ---------------- */

function openNote(id) {
  state.currentId = id;
  state.revealed = false;
  renderNote();
  show('view');
}

function renderNote() {
  const n = findNote(state.currentId);
  if (!n) { renderList(); show('list'); return; }
  $('view-title').textContent = n.title || '(untitled)';
  const s = $('view-secret');
  if (!n.secret) {
    s.textContent = '(empty)';
    s.className = 'secret masked';
  } else if (state.revealed) {
    s.textContent = n.secret;
    s.className = 'secret';
  } else {
    s.textContent = '••••••••';
    s.className = 'secret masked';
  }
  $('view-toggle').textContent = state.revealed ? 'Hide' : 'Show';
  $('view-toggle').disabled = !n.secret;
  $('view-copy').disabled = !n.secret;
  $('view-desc').textContent = n.desc || '';
  $('view-desc-card').hidden = !n.desc;
}

function hideSecret() {
  if (state.revealed) {
    state.revealed = false;
    if (isUnlocked() && state.currentId) renderNote();
  }
}

async function deleteNote() {
  const n = findNote(state.currentId);
  if (!n) return;
  if (!confirm(`Delete "${n.title || 'this note'}"? This cannot be undone.`)) return;
  state.notes = state.notes.filter((x) => x.id !== n.id);
  try {
    await persist();
  } catch (ex) {
    state.notes.push(n);
    toast('Could not delete: ' + ex.message);
    return;
  }
  state.currentId = null;
  renderList();
  show('list');
  toast('Note deleted');
}

/* ---------------- clipboard ---------------- */

let clipTimer = null;

function legacyCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.append(ta);
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  ta.remove();
  return ok;
}

async function copySecret() {
  const n = findNote(state.currentId);
  if (!n || !n.secret) return;
  let ok = false;
  try {
    await navigator.clipboard.writeText(n.secret);
    ok = true;
  } catch {
    ok = legacyCopy(n.secret);
  }
  if (!ok) { toast('Copy failed. Tap Show and copy it by hand.'); return; }
  toast('Copied. The clipboard will be cleared in 1 minute.');
  clearTimeout(clipTimer);
  clipTimer = setTimeout(clearClipboard, CLIPBOARD_CLEAR_MS);
}

async function clearClipboard() {
  clipTimer = null;
  // Best effort: iOS may refuse this if the app is not in the foreground.
  try { await navigator.clipboard.writeText(''); } catch { /* ignore */ }
}

/* ---------------- edit ---------------- */

function editNote(id) {
  state.editingId = id;
  const n = id ? findNote(id) : null;
  $('edit-heading').textContent = n ? 'Edit note' : 'New note';
  $('edit-title').value = n ? n.title : '';
  $('edit-secret').value = n ? n.secret : '';
  $('edit-desc').value = n ? n.desc : '';
  $('edit-error').textContent = '';
  show('edit');
  if (!n) $('edit-title').focus();
}

async function saveNote() {
  const title = $('edit-title').value.trim();
  const secret = $('edit-secret').value;
  const desc = $('edit-desc').value.trim();
  const err = $('edit-error');
  if (!title) { err.textContent = 'Please give the note a title.'; $('edit-title').focus(); return; }

  const before = state.notes.map((n) => ({ ...n }));
  const now = Date.now();
  let id = state.editingId;
  if (id) {
    const n = findNote(id);
    Object.assign(n, { title, secret, desc, updated: now });
  } else {
    id = newId();
    state.notes.push({ id, title, secret, desc, created: now, updated: now });
  }

  const btn = $('edit-save');
  btn.disabled = true;
  try {
    await persist();
  } catch (ex) {
    state.notes = before;
    err.textContent = 'Could not save: ' + ex.message;
    return;
  } finally {
    btn.disabled = false;
  }
  clearFields('edit-title', 'edit-secret', 'edit-desc');
  state.editingId = null;
  renderList();
  openNote(id);
  toast('Saved');
}

function cancelEdit() {
  const id = state.editingId;
  state.editingId = null;
  clearFields('edit-title', 'edit-secret', 'edit-desc');
  if (id && findNote(id)) openNote(id);
  else { renderList(); show('list'); }
}

/* ---------------- settings ---------------- */

function backupFileName() {
  const d = new Date();
  const pad = (x) => String(x).padStart(2, '0');
  return `vault-backup-${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}.json`;
}

async function exportBackup() {
  try {
    const blob = await dbGet('vault');
    if (!blob) return;
    const text = JSON.stringify(blob, null, 2);
    const name = backupFileName();
    const file = new File([text], name, { type: 'application/json' });

    if (navigator.canShare && navigator.canShare({ files: [file] })) {
      try {
        await navigator.share({ files: [file], title: 'Vault backup' });
        toast('Backup shared');
      } catch (ex) {
        if (ex.name !== 'AbortError') toast('Could not share: ' + ex.message);
      }
      return;
    }
    const url = URL.createObjectURL(file);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    toast('Backup downloaded');
  } catch (ex) {
    toast('Export failed: ' + ex.message);
  }
}

async function importBackup(e) {
  e.preventDefault();
  const err = $('import-error');
  err.textContent = '';
  const file = $('import-file').files[0];
  const pw = $('import-pw').value;
  if (!file) { err.textContent = 'Choose a backup file first.'; return; }
  if (!pw) { err.textContent = 'Enter the master password of the backup.'; return; }

  const btn = $('import-btn');
  setBusy(btn, true, 'Checking…');
  try {
    let blob;
    try { blob = JSON.parse(await file.text()); } catch { throw new Error('This is not a Vault file.'); }
    const res = await openBlob(pw, blob);
    if (!res) { err.textContent = 'Wrong password for this backup.'; return; }
    const count = res.payload.notes.length;
    if (!confirm(`Replace all notes on this phone with the ${count} note(s) from the backup?\n\nFrom now on, use the backup's master password to unlock.`)) return;
    await dbSet('vault', blob);
    state.key = res.key;
    state.kdf = blob.kdf;
    state.notes = res.payload.notes;
    clearFields('import-file', 'import-pw');
    renderList();
    show('list');
    toast(`Restored ${count} note(s)`);
  } catch (ex) {
    err.textContent = ex.message;
  } finally {
    setBusy(btn, false);
  }
}

async function changePassword(e) {
  e.preventDefault();
  const err = $('pw-error');
  err.textContent = '';
  const cur = $('pw-current').value;
  const pw = $('pw-new').value;
  const pw2 = $('pw-new2').value;
  if (pw.length < MIN_PASSWORD_LENGTH) { err.textContent = `New password needs at least ${MIN_PASSWORD_LENGTH} characters.`; return; }
  if (pw !== pw2) { err.textContent = 'The new passwords do not match.'; return; }

  const btn = $('pw-btn');
  setBusy(btn, true, 'Changing…');
  try {
    const blob = await dbGet('vault');
    const res = await openBlob(cur, blob);
    if (!res) { err.textContent = 'Current master password is wrong.'; return; }
    const kdf = newKdf();
    const key = await deriveKey(pw, fromB64(kdf.salt), kdf.iterations);
    const newBlob = await encryptVault(key, kdf, { notes: state.notes });
    await dbSet('vault', newBlob);
    state.key = key;
    state.kdf = kdf;
    clearFields('pw-current', 'pw-new', 'pw-new2');
    toast('Master password changed. Make a new backup.');
  } catch (ex) {
    err.textContent = ex.message;
  } finally {
    setBusy(btn, false);
  }
}

async function eraseVault() {
  if (!confirm('Erase ALL notes on this phone? This cannot be undone.')) return;
  const typed = prompt('To confirm, type ERASE');
  if (typed === null || typed.trim().toUpperCase() !== 'ERASE') { toast('Nothing was erased'); return; }
  try {
    await dbDel('vault');
  } catch (ex) {
    toast('Could not erase: ' + ex.message);
    return;
  }
  lock();
  show('setup');
  toast('Vault erased');
}

function requestPersistentStorage() {
  try {
    if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  } catch { /* ignore */ }
}

/* ---------------- auto-lock ---------------- */

function touch() { state.lastActivity = Date.now(); }

function onHidden() {
  if (state.hiddenAt === null) state.hiddenAt = Date.now();
  document.body.classList.add('privacy');
  hideSecret();
}

function onVisible() {
  document.body.classList.remove('privacy');
  const away = state.hiddenAt === null ? 0 : Date.now() - state.hiddenAt;
  state.hiddenAt = null;
  if (isUnlocked() && (away > AUTOLOCK_BACKGROUND_MS || Date.now() - state.lastActivity > AUTOLOCK_IDLE_MS)) {
    lock();
  }
}

document.addEventListener('visibilitychange', () => (document.hidden ? onHidden() : onVisible()));
window.addEventListener('pagehide', onHidden);
window.addEventListener('pageshow', () => { if (!document.hidden) onVisible(); });
for (const ev of ['pointerdown', 'keydown', 'input', 'scroll']) {
  window.addEventListener(ev, touch, { passive: true, capture: true });
}
setInterval(() => {
  if (isUnlocked() && !document.hidden && Date.now() - state.lastActivity > AUTOLOCK_IDLE_MS) lock();
}, 10 * 1000);

/* ---------------- wiring ---------------- */

function wire() {
  $('setup-form').addEventListener('submit', createVault);
  $('unlock-form').addEventListener('submit', unlock);

  $('list-lock').addEventListener('click', lock);
  $('list-new').addEventListener('click', () => editNote(null));
  $('list-settings').addEventListener('click', () => show('settings'));
  $('search').addEventListener('input', renderList);

  $('view-back').addEventListener('click', () => { state.revealed = false; renderList(); show('list'); });
  $('view-edit').addEventListener('click', () => editNote(state.currentId));
  $('view-toggle').addEventListener('click', () => { state.revealed = !state.revealed; renderNote(); });
  $('view-copy').addEventListener('click', copySecret);
  $('view-delete').addEventListener('click', deleteNote);

  $('edit-cancel').addEventListener('click', cancelEdit);
  $('edit-save').addEventListener('click', saveNote);
  $('edit-form').addEventListener('submit', (e) => { e.preventDefault(); saveNote(); });

  $('settings-back').addEventListener('click', () => { renderList(); show('list'); });
  $('export-btn').addEventListener('click', exportBackup);
  $('import-form').addEventListener('submit', importBackup);
  $('pw-form').addEventListener('submit', changePassword);
  $('erase-btn').addEventListener('click', eraseVault);

  $('app-version').textContent = APP_VERSION;
}

function isStandalone() {
  return window.navigator.standalone === true || window.matchMedia('(display-mode: standalone)').matches;
}

function isIOS() {
  return /iPad|iPhone|iPod/.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
}

async function init() {
  wire();

  if (!window.crypto || !crypto.subtle || !window.indexedDB) {
    fatal(new Error('This browser is missing features Vault needs. Open it over https:// in Safari.'));
    return;
  }

  if (isIOS() && !isStandalone()) $('install-banner').hidden = false;

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').catch((e) => console.warn('Service worker not registered:', e));
  }

  try {
    const blob = await dbGet('vault');
    show(blob ? 'unlock' : 'setup');
    if (blob) $('unlock-pw').focus();
  } catch (ex) {
    fatal(new Error('Could not open storage: ' + ex.message));
  }
}

init();
