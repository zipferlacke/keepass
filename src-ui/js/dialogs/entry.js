/**
 * entry.js — der Dialog für einen Eintrag.
 *
 * Ein Formular in zwei Ansichten: Als Zugang zeigt es Benutzer, Passwort,
 * Adresse und Einmalcode, als Dateiablage nur Name, Notiz und Anhänge. Das
 * Umschalten blendet nur Felder aus; gespeichert wird in beiden Fällen
 * dasselbe.
 *
 * Geheimnisse bleiben im Kern: Der Dialog zeigt eine Maske, und nur ein
 * geänderter Wert wird beim Speichern als Token übergeben.
 *
 * Ebenfalls enthalten sind die Anhänge (einlesen, ablegen, umbenennen,
 * ansehen); die Vollbild-Vorschau steht am Ende der Datei.
 */

import * as vault from '../data/vault.js';
import * as settings from '../data/settings.js';
import * as qr from '../data/qr.js';
import * as preview from '../data/preview.js';
import { parseOtpauth, buildOtpauth } from '../data/totp.js';
import { passwordStrength as localStrength, checkPwnedByHash } from '../data/security.js';
import { loadAttachments, sizeOfDataUrl, formatBytes, downloadWithWarning, generatePassword } from '../data/attachments.js';
import { copyPlain, scheduleClipboardClear } from '../ui/clipboard.js';
import { dialog, banner, closeHostDialog, selectPicker, zurueckZu, renderQrCode } from '../ui/libs.js';
import { resolvedColor } from '../core/theme.js';
import { state, esc, SECRET_MASK } from '../core/state.js';
import { aufdeckbar } from '../ui/aufdecken.js';
import { markUsed, byId, isFileEntry, formatDate, WURZEL, ordnerAnzeige } from '../core/entries.js';
import { zeichne, renderAll, refreshFromVault, nachStrukturaenderung } from '../core/render.js';
import { isTauri, listen } from '../core/platform.js';
import { t, gebiet } from '../core/i18n.js';
import { openFolderDialog } from './folder.js';
import { tickTotp } from '../pages/totp.js';

/* =========================================================
   Eintrags-Dialog
   ========================================================= */
/**
 * Eintrag bearbeiten oder anlegen.
 *
 * Ansichten: `full` mit allen Feldern und `files` als reine Dateiablage
 * (Name, Ordner, Dateien, Notizen). Reine Dateiablagen (siehe `isFileEntry`)
 * öffnen als `files`; oben im Dialog lässt sich umschalten.
 *
 * `files` sind bereits eingelesene Anhänge (`staged:`), etwa aus dem
 * Ablegen aufs Fenster.
 */
export async function openEntryDialog(id, prefill = {}, { mode = null, files = [], zurueck = null } = {}) {
  const e = id != null ? vault.getEntry(id) : {
    id: null, folder: vault.folders()[0] ?? WURZEL, name: '', username: '', url: '',
    notes: '', tags: [], passkey: false, expires: null, attachments: [],
    hasPassword: false, passwordToken: null,
    hasTotp: false, totpToken: null,
    totpConfig: { digits: 6, period: 30, algorithm: 'SHA1' }
  };
  if (!e) return;

  // Werte aus einem Scan vorbelegen
  Object.assign(e, {
    name: prefill.name ?? e.name,
    username: prefill.username ?? e.username,
    url: prefill.url ?? e.url,
    notes: prefill.notes ?? e.notes,
    folder: prefill.folder ?? e.folder
  });
  if (prefill.totpConfig) e.totpConfig = prefill.totpConfig;

  const initialMode = mode ?? (e.id && isFileEntry(e) ? 'files' : 'full');
  state.dialogEntryId = e.id;
  if (e.id) markUsed(e.id);

  state.dialogAttachments = await loadAttachments(e);
  await addStagedAttachments(files);

  // Die Geheimnisfelder starten leer; „anzeigen" holt den Wert, und nur ein
  // geänderter Wert wird geschrieben.
  state.secretEdits = {
    password: prefill.password ?? null,
    totp: prefill.totpSecret ?? null
  };
  const prefilled = { password: Boolean(prefill.password), totp: Boolean(prefill.totpSecret) };

  const tc = e.totpConfig ?? { digits: 6, period: 30, algorithm: 'SHA1' };
  // Der laufende Code kommt aus dem Kern und braucht ein gespeichertes Secret.
  const zeigtCode = Boolean(e.id && e.hasTotp && e.totpToken);
  const strength = e.id ? state.strength.get(e.id) : null;

  const content = `
    <div class="mode-switch" role="tablist" aria-label="${t('dialoge.eintrag.ansicht.ariaLabel')}">
      <button type="button" role="tab" data-mode="files"><span class="msr">folder_zip</span>${t('dialoge.eintrag.ansicht.dateien')}</button>
      <button type="button" role="tab" data-mode="full"><span class="msr">key</span>${t('dialoge.eintrag.ansicht.alleFelder')}</button>
    </div>

    <div class="dlg-field">
      <label for="fld-name">${t('dialoge.eintrag.felder.name')}</label>
      <div class="dlg-input-row"><input id="fld-name" type="text" name="name" value="${esc(e.name)}" required></div>
    </div>

    <div class="dlg-grid">
      <div class="dlg-field">
        <label for="fld-folder">${t('dialoge.eintrag.felder.ordner')}</label>
        <div class="dlg-input-row">
          <select id="fld-folder" name="folder" data-sp-picker>
            ${ordnerAuswahl(e.folder).map(f => `<option value="${esc(f)}" ${f === e.folder ? 'selected' : ''}>${esc(ordnerAnzeige(f))}</option>`).join('')}
            <option value="${NEUER_ORDNER}">${t('dialoge.eintrag.felder.neuerOrdner')}</option>
          </select>
        </div>
      </div>
      <div class="dlg-field">
        <label for="fld-tags">${t('dialoge.eintrag.felder.tags')}</label>
        <div class="dlg-input-row"><input id="fld-tags" type="text" name="tags" value="${esc((e.tags ?? []).join(', '))}"></div>
      </div>
    </div>

    <div class="dlg-field" data-only="full">
      <label for="fld-url">${t('dialoge.eintrag.felder.url')}</label>
      <div class="dlg-input-row"><input id="fld-url" type="text" name="url" value="${esc(e.url)}"></div>
    </div>

    <!-- ===== Passwort ===== -->
    <details class="dlg-section" data-only="full" ${e.hasPassword || prefilled.password ? 'open' : ''}>
      <summary><span class="msr">key</span>${t('dialoge.eintrag.passwort.titel')}<span class="dlg-section-hint">${esc(e.username) || (e.hasPassword ? t('dialoge.eintrag.passwort.gesetzt') : t('dialoge.eintrag.passwort.leer'))}</span></summary>
      <div class="dlg-section-body">
        <div class="dlg-field">
          <label for="fld-username">${t('dialoge.eintrag.passwort.benutzername')}</label>
          <div class="dlg-input-row">
            <input id="fld-username" type="text" name="username" value="${esc(e.username)}">
            <button type="button" class="button" data-shape="round" id="dlg-copy-user" title="${t('dialoge.eintrag.allgemein.kopieren')}"><span class="msr">content_copy</span></button>
          </div>
        </div>
        <div class="dlg-field">
          <label for="fld-password">${t('dialoge.eintrag.passwort.passwort')}</label>
          <div class="dlg-input-row">
            <input id="fld-password" type="password" autocomplete="new-password"
                   value="${prefilled.password ? esc(prefill.password) : (e.hasPassword ? SECRET_MASK : '')}"
                   placeholder="${e.hasPassword || prefilled.password ? '' : t('dialoge.eintrag.passwort.platzhalter')}">
            <button type="button" class="button" data-shape="round" id="dlg-reveal-pw" title="${t('dialoge.eintrag.allgemein.anzeigen')}" ${e.hasPassword ? '' : 'disabled'}><span class="msr">visibility</span></button>
            <button type="button" class="button" data-shape="round" id="dlg-gen-pw" title="${t('dialoge.eintrag.passwort.neuErzeugen')}"><span class="msr">autorenew</span></button>
            <button type="button" class="button" data-shape="round" id="dlg-copy-pw" title="${t('dialoge.eintrag.allgemein.kopieren')}" ${e.hasPassword ? '' : 'disabled'}><span class="msr">content_copy</span></button>
          </div>
          <div class="strength-meter" id="dlg-strength" data-score="${strength?.score ?? 0}">
            <div class="strength-bars"><span></span><span></span><span></span><span></span></div>
            <div class="strength-text">
              <span id="dlg-strength-label">${strength ? t('dialoge.eintrag.passwort.staerke', { label: esc(strength.label) }) : '—'}</span>
              <span id="dlg-strength-extra">${strength ? t('dialoge.eintrag.passwort.bit', { n: strength.entropy }) : ''}</span>
            </div>
          </div>
          <p class="dlg-note">${t('dialoge.eintrag.passwort.hinweis')}</p>
        </div>
        <div class="dlg-field">
          <label for="fld-expires">${t('dialoge.eintrag.passwort.ablaufdatum')}</label>
          <div class="dlg-input-row">
            <input id="fld-expires" type="date" name="expires" value="${esc(e.expires ?? '')}">
            <button type="button" class="button" data-shape="round" id="dlg-clear-expiry" title="${t('dialoge.eintrag.passwort.ablaufEntfernen')}"><span class="msr">event_busy</span></button>
          </div>
        </div>
      </div>
    </details>

    <!-- ===== TOTP ===== -->
    <details class="dlg-section" data-only="full" ${e.hasTotp || prefilled.totp ? 'open' : ''}>
      <summary><span class="msr">timer</span>${t('dialoge.eintrag.totp.titel')}<span class="dlg-section-hint">${zeigtCode
        ? `<span class="dlg-totp-hint" data-totp="${e.id}">······</span>`
        : (e.hasTotp ? t('dialoge.eintrag.totp.eingerichtet') : t('dialoge.eintrag.totp.nichtEingerichtet'))}</span></summary>
      <div class="dlg-section-body">
        ${zeigtCode ? `<div class="dlg-totp-now">
          <span class="dlg-totp-code" data-totp="${e.id}" title="${t('dialoge.eintrag.totp.aktuellerCode')}">······</span>
          <span class="dlg-totp-sec"><span data-sec="${e.id}"></span>&nbsp;s</span>
          <button type="button" class="button" data-shape="round" id="dlg-copy-totp" title="${t('dialoge.eintrag.allgemein.kopieren')}"><span class="msr">content_copy</span></button>
        </div>` : ''}
        <div class="dlg-field">
          <label for="fld-totp">${t('dialoge.eintrag.totp.secret')}</label>
          <div class="dlg-input-row">
            <input id="fld-totp" type="password" autocomplete="off"
                   value="${prefilled.totp ? esc(prefill.totpSecret) : (e.hasTotp ? SECRET_MASK : '')}"
                   placeholder="${e.hasTotp || prefilled.totp ? '' : 'JBSWY3DPEHPK3PXP'}">
            <button type="button" class="button" data-shape="round" id="dlg-reveal-totp" title="${t('dialoge.eintrag.allgemein.anzeigen')}" ${e.hasTotp ? '' : 'disabled'}><span class="msr">visibility</span></button>
            <button type="button" class="button" data-shape="round" id="dlg-scan-cam" title="${t('dialoge.eintrag.totp.scanKamera')}"><span class="msr">qr_code_scanner</span></button>
            <button type="button" class="button" data-shape="round" id="dlg-scan-file" title="${t('dialoge.eintrag.totp.scanBild')}"><span class="msr">image_search</span></button>
          </div>
        </div>
        <div class="dlg-grid">
          <div class="dlg-field">
            <label for="fld-digits">${t('dialoge.eintrag.totp.stellen')}</label>
            <div class="dlg-input-row"><input id="fld-digits" type="number" name="digits" min="6" max="8" value="${tc.digits}"></div>
          </div>
          <div class="dlg-field">
            <label for="fld-period">${t('dialoge.eintrag.totp.intervall')}</label>
            <div class="dlg-input-row"><input id="fld-period" type="number" name="period" min="10" max="120" value="${tc.period}"></div>
          </div>
        </div>
        <div class="dlg-field">
          <label for="fld-algorithm">${t('dialoge.eintrag.totp.algorithmus')}</label>
          <div class="dlg-input-row">
            <select id="fld-algorithm" name="algorithm" data-sp-picker data-sp-search="false">
              ${['SHA1', 'SHA256', 'SHA512'].map(a => `<option value="${a}" ${tc.algorithm === a ? 'selected' : ''}>${a}</option>`).join('')}
            </select>
          </div>
        </div>
        <button type="button" class="button" data-shape="full" id="dlg-show-qr" ${e.hasTotp || prefilled.totp ? '' : 'disabled'}><span class="msr">qr_code_2</span>&nbsp;${t('dialoge.eintrag.totp.qrCode')}</button>
      </div>
    </details>

    <!-- ===== Passkey ===== -->
    <details class="dlg-section" data-only="full" ${e.passkey ? 'open' : ''}>
      <summary><span class="msr">passkey</span>${t('dialoge.eintrag.passkey.titel')}<span class="dlg-section-hint">${e.passkey ? t('dialoge.eintrag.passkey.hinterlegt') : t('dialoge.eintrag.passkey.keiner')}</span></summary>
      <div class="dlg-section-body">
        ${e.passkey ? `<div class="setting" style="padding:0;border:none">
          <div class="setting-label"><strong>${esc(e.passkeySite || t('dialoge.eintrag.passkey.titel'))}</strong>
            <small>${e.passkeyUser ? t('dialoge.eintrag.passkey.konto', { name: esc(e.passkeyUser) }) : ''}${t('dialoge.eintrag.passkey.beschreibung')}</small></div>
        </div>`
        : `<p class="dlg-note" style="margin:0">${t('dialoge.eintrag.passkey.hinweis')}</p>`}
      </div>
    </details>

    <!-- ===== Anhänge — immer sichtbar ===== -->
    <div class="dlg-plain">
      <div class="dlg-plain-head">
        <span class="msr">attach_file</span><span id="dlg-att-title">${t('dialoge.eintrag.anhaenge.titel')}</span>
        <span class="dlg-plain-hint" id="dlg-att-count">${(e.attachments ?? []).length}</span>
      </div>
      <div class="attachment-grid" id="dlg-attachments"></div>
      <div class="dlg-attach-actions">
        <button type="button" class="button" data-shape="full" id="btn-attach">
          <span class="msr">upload_file</span>&nbsp;<span id="btn-attach-text">${t('dialoge.eintrag.anhaenge.anhaengen')}</span>
        </button>
        <button type="button" class="button" data-shape="full" id="btn-new-file" data-only="files">
          <span class="msr">note_add</span>&nbsp;${t('dialoge.eintrag.anhaenge.neueDatei')}
        </button>
      </div>
    </div>

    <div class="dlg-plain" id="dlg-notes-block">
      <div class="dlg-plain-head"><span class="msr">notes</span>${t('dialoge.eintrag.notizen')}</div>
      <textarea id="fld-notes" name="notes" rows="3">${esc(e.notes)}</textarea>
    </div>`;

  const result = await dialog({
    title: e.id ? esc(e.name) : (initialMode === 'files' ? t('dialoge.eintrag.titel.neueDateiablage') : t('dialoge.eintrag.titel.neuerEintrag')),
    content,
    confirmText: t('dialoge.eintrag.knoepfe.speichern'),
    cancelText: t('allgemein.knoepfe.abbrechen'),
    onBack: zurueckZu(zurueck),
    onInsert: () => queueMicrotask(() => wireEntryDialog(e, prefilled, initialMode))
  });

  state.dialogEntryId = null;
  if (!(result?.submit ?? result)) { state.secretEdits = null; return; }

  const d = result.data ?? {};

  // Einem reinen Datei-Eintrag wurde die letzte Datei genommen: ganz in den
  // Papierkorb oder als leeren Eintrag behalten?
  if (e.id && isFileEntry(e) && !state.dialogAttachments.length) {
    const weg = await dialog({
      title: t('dialoge.eintrag.letzteDatei.titel'),
      type: 'warning',
      content: t('dialoge.eintrag.letzteDatei.text', { name: esc(e.name) }),
      confirmText: t('dialoge.eintrag.letzteDatei.loeschen'),
      cancelText: t('dialoge.eintrag.letzteDatei.behalten')
    });
    if (weg?.submit ?? weg) {
      state.secretEdits = null;
      await vault.deleteEntry(e.id);
      return nachStrukturaenderung(t('dialoge.eintrag.letzteDatei.geloescht'));
    }
  }

  // --- Geheimnisse: nur bei Änderung übergeben ---
  let passwordToken = e.passwordToken;
  const newPassword = state.secretEdits?.password;
  if (newPassword !== null && newPassword !== undefined) {
    passwordToken = await vault.setSecret(passwordToken, newPassword);
  }

  let totpToken = e.totpToken;
  let totpConfig = { digits: Number(d.digits ?? 6), period: Number(d.period ?? 30), algorithm: String(d.algorithm ?? 'SHA1') };
  const newTotp = state.secretEdits?.totp;
  if (newTotp !== null && newTotp !== undefined) {
    const parsed = newTotp.startsWith('otpauth://') ? parseOtpauth(newTotp) : null;
    if (parsed) totpConfig = { digits: parsed.digits, period: parsed.period, algorithm: parsed.algorithm };
    totpToken = newTotp ? await vault.setSecret(totpToken, parsed?.secret ?? newTotp) : null;
  }

  // --- Anhänge als Verweise ---
  // Gespeicherte Anhänge tragen ihre Nummer, neu ausgewählte ein `staged:`;
  // `vault_save_entry` löst beides auf.
  const attachments = state.dialogAttachments.map(att => ({ name: att.name, ref: att.ref }));

  const saved = await vault.saveEntry({
    id: e.id,
    name: String(d.name ?? '').trim(),
    folder: String(d.folder ?? '').trim() || WURZEL,
    username: String(d.username ?? ''),
    url: String(d.url ?? ''),
    notes: String(d.notes ?? ''),
    tags: String(d.tags ?? '').split(',').map(x => x.trim()).filter(Boolean),
    passkey: Boolean(e.passkey),
    expires: String(d.expires ?? '') || null,
    hasPassword: Boolean(passwordToken),
    passwordToken,
    hasTotp: Boolean(totpToken),
    totpToken,
    totpConfig,
    attachments
  });

  // Der Kern schreibt die Datenbank verschlüsselt auf die Platte.
  await vault.commit();

  const changedPassword = newPassword !== null && newPassword !== undefined;

  state.secretEdits = null;
  await refreshFromVault();
  renderAll({ ohne: ['einstellungen'] });
  banner(t('dialoge.eintrag.meldungen.gespeichert'), 'success');

  // Ein neu gesetztes Passwort wird einzeln auf Leaks geprüft.
  if (changedPassword && settings.get('checks.passwordBreach', true)) {
    checkSingleEntry(saved?.id ?? e.id);
  }
}

/** Prüft ein einzelnes Passwort gegen die Leak-Datenbank. */
async function checkSingleEntry(id) {
  if (!id) return;
  const entry = vault.getEntry(id);
  if (!entry?.passwordToken) return;

  const hash = await vault.hashFor(entry);
  if (!hash) return;

  const result = await checkPwnedByHash(hash);
  if (result.error) return;

  state.pwned.set(id, result);
  zeichne('einträge');
  zeichne('übersicht');

  if (result.found) {
    banner(t('dialoge.eintrag.meldungen.leak', { n: result.count.toLocaleString(gebiet()) }), 'warning', 8000);
  }
}

function wireEntryDialog(entry, prefilled = {}, mode = 'full') {
  const pw = document.getElementById('fld-password');
  if (!pw) return;

  wireOrdnerAuswahl();
  wireTotpCode(entry);

  setEntryMode(mode);
  document.querySelectorAll('.mode-switch [data-mode]').forEach(btn =>
    btn.addEventListener('click', () => setEntryMode(btn.dataset.mode)));

  const meter = document.getElementById('dlg-strength');
  const label = document.getElementById('dlg-strength-label');
  const extra = document.getElementById('dlg-strength-extra');

  // `loaded`: das Feld enthält den echten Wert statt der Maske.
  let loaded = !entry.passwordToken || Boolean(prefilled.password);

  /** Holt den echten Wert aus dem Kern — beim ersten Bearbeiten. */
  const ensureLoaded = async () => {
    if (loaded) return;
    loaded = true;
    pw.value = await vault.revealSecret(entry.passwordToken);
    // Nur Anzeigen zählt nicht als Änderung
    state.secretEdits.password = null;
  };

  const updateStrength = () => {
    const s = localStrength(pw.value);
    meter.dataset.score = s.score;
    label.textContent = t('dialoge.eintrag.passwort.staerke', { label: s.label });
    extra.textContent = t('dialoge.eintrag.passwort.bit', { n: s.entropy });
  };

  // Fokus oder Klick lädt den Wert zum Bearbeiten.
  pw.addEventListener('focus', ensureLoaded, { once: false });
  pw.addEventListener('pointerdown', ensureLoaded);

  pw.addEventListener('input', () => {
    if (!loaded) return;               // vor dem Laden ignorieren
    state.secretEdits.password = pw.value;
    updateStrength();
  });

  // Aufgedeckt ist das Feld ein Textfeld, damit sich das Passwort am Handy
  // markieren und kopieren lässt.
  const klar = aufdeckbar(pw);
  const augePw = document.getElementById('dlg-reveal-pw');
  const zeigePw = an => {
    klar.zeigen(an);
    if (augePw) {
      augePw.querySelector('.msr').textContent = an ? 'visibility_off' : 'visibility';
      augePw.title = an ? t('dialoge.eintrag.allgemein.verbergen') : t('dialoge.eintrag.allgemein.anzeigen');
    }
  };

  augePw?.addEventListener('click', async () => {
    await ensureLoaded();
    zeigePw(!klar.sichtbar);
  });

  document.getElementById('dlg-gen-pw')?.addEventListener('click', () => {
    loaded = true;
    pw.value = generatePassword(20);
    zeigePw(true);
    state.secretEdits.password = pw.value;
    updateStrength();
  });

  document.getElementById('dlg-copy-pw')?.addEventListener('click', async () => {
    // Ungeladen: der Wert geht direkt aus dem Kern in die Zwischenablage
    if (!loaded) {
      const ok = await vault.copySecret(entry.passwordToken);
      if (ok) { banner(t('dialoge.eintrag.meldungen.passwortKopiert'), 'success', 1800); scheduleClipboardClear(); }
      return;
    }
    copyPlain(pw.value, t('dialoge.eintrag.meldungen.passwortKopiert'));
  });

  document.getElementById('dlg-copy-user')?.addEventListener('click', () =>
    copyPlain(document.getElementById('fld-username').value, t('dialoge.eintrag.meldungen.benutzernameKopiert')));

  document.getElementById('dlg-clear-expiry')?.addEventListener('click', () => {
    document.getElementById('fld-expires').value = '';
  });

  wireTotpControls(entry, prefilled);
  wireAttachments();
}

/** Die Ansicht des Eintragsdialogs, oder `null`, wenn keiner offen ist. */
function entryMode() {
  return document.getElementById('dlg-attachments')?.closest('dialog')?.dataset.entryMode ?? null;
}

/**
 * Wert der Ordnerauswahl für „Neuer Ordner …“. Ordnerpfade beginnen nie
 * mit „/“, der Wert ist also eindeutig.
 */
const NEUER_ORDNER = '/neu';

/** Die bestehenden Ordner, dazu der des Eintrags, falls es ihn noch nicht gibt. */
function ordnerAuswahl(aktuell) {
  const alle = vault.folders().filter(Boolean);
  if (aktuell && !alle.includes(aktuell)) alle.unshift(aktuell);
  return alle.length ? alle : [WURZEL];
}

/** Aktueller TOTP-Code im Dialog: sofort füllen, Knopf kopiert ihn. */
function wireTotpCode(entry) {
  const knopf = document.getElementById('dlg-copy-totp');
  if (!knopf) return;
  tickTotp();
  knopf.addEventListener('click', ev => {
    ev.preventDefault();
    const code = state.codes.get(entry.id)?.code;
    if (!code) return;
    markUsed(entry.id);
    copyPlain(code, t('totp.kopiert'));
  });
}

/**
 * „Neuer Ordner …“ öffnet den Ordnerdialog über dem Eintrag. Danach ist der
 * neue Ordner gewählt; beim Abbrechen bleibt die vorige Wahl.
 */
function wireOrdnerAuswahl() {
  const auswahl = document.getElementById('fld-folder');
  if (!auswahl) return;
  let vorher = auswahl.value;

  auswahl.addEventListener('change', async () => {
    if (auswahl.value !== NEUER_ORDNER) { vorher = auswahl.value; return; }
    auswahl.value = vorher;

    const pfad = await openFolderDialog();
    if (!pfad) return;

    // Neu einfügen statt nur umstellen: Der Picker zeichnet sich bei
    // geänderten Optionen neu.
    [...auswahl.options].filter(o => o.value === pfad).forEach(o => o.remove());
    const neu = new Option(pfad, pfad, true, true);
    auswahl.insertBefore(neu, auswahl.querySelector(`option[value="${NEUER_ORDNER}"]`));
    vorher = pfad;
  });
}

/** Schaltet den offenen Eintragsdialog zwischen Dateiablage und allen Feldern um. */
function setEntryMode(mode) {
  const host = document.getElementById('dlg-attachments')?.closest('dialog');
  if (!host) return;

  host.dataset.entryMode = mode;
  host.querySelectorAll('[data-only]').forEach(el => { el.hidden = el.dataset.only !== mode; });
  host.querySelectorAll('.mode-switch [data-mode]').forEach(btn =>
    btn.setAttribute('aria-selected', String(btn.dataset.mode === mode)));

  const files = mode === 'files';

  // In der Dateiablage sind Notizen nur sichtbar, wenn welche vorhanden sind.
  const notes = document.getElementById('fld-notes');
  document.getElementById('dlg-notes-block').hidden = files && !notes?.value.trim();

  document.getElementById('dlg-att-title').textContent = files ? t('dialoge.eintrag.anhaenge.dateienTitel') : t('dialoge.eintrag.anhaenge.titel');
  document.getElementById('btn-attach-text').textContent = files ? t('dialoge.eintrag.anhaenge.dateienHinzufuegen') : t('dialoge.eintrag.anhaenge.anhaengen');
  renderAttachments();
}

/* ---------- TOTP-Steuerung im Dialog ---------- */
function wireTotpControls(entry, prefilled = {}) {
  const field = document.getElementById('fld-totp');
  if (!field) return;

  let loaded = !entry.totpToken || Boolean(prefilled.totp);

  const ensureLoaded = async () => {
    if (loaded) return;
    loaded = true;
    field.value = await vault.revealSecret(entry.totpToken);
    state.secretEdits.totp = null;
  };

  field.addEventListener('focus', ensureLoaded);
  field.addEventListener('pointerdown', ensureLoaded);
  field.addEventListener('input', () => {
    if (loaded) state.secretEdits.totp = field.value;
  });

  const klar = aufdeckbar(field);
  const auge = document.getElementById('dlg-reveal-totp');
  auge?.addEventListener('click', async () => {
    await ensureLoaded();
    const an = !klar.sichtbar;
    klar.zeigen(an);
    auge.querySelector('.msr').textContent = an ? 'visibility_off' : 'visibility';
    auge.title = an ? t('dialoge.eintrag.allgemein.verbergen') : t('dialoge.eintrag.allgemein.anzeigen');
  });

  const applyUri = uri => {
    loaded = true;
    const p = parseOtpauth(uri);
    if (!p) { field.value = uri; state.secretEdits.totp = uri; return; }
    field.value = p.secret;
    state.secretEdits.totp = p.secret;
    const set = (id, v) => { const el = document.getElementById(id); if (el && v) el.value = v; };
    set('fld-digits', p.digits);
    set('fld-period', p.period);
    set('fld-algorithm', p.algorithm);
    const name = document.getElementById('fld-name');
    if (name && !name.value) name.value = p.issuer || p.name;
    document.getElementById('dlg-show-qr')?.removeAttribute('disabled');
  };

  document.getElementById('dlg-scan-cam')?.addEventListener('click', async () => {
    if (!qr.scannerAvailable()) { banner(scannerHint(), 'warning', 7000); return; }
    try {
      const uri = await scanWithCamera();
      if (uri) { applyUri(uri); banner(t('dialoge.eintrag.meldungen.qrUebernommen'), 'success'); }
    } catch (err) {
      if (err.message !== 'abgebrochen') banner(t('dialoge.eintrag.meldungen.scanFehlgeschlagen', { fehler: err.message }), 'error');
    }
  });

  document.getElementById('dlg-scan-file')?.addEventListener('click', () => {
    if (!qr.scannerAvailable()) { banner(scannerHint(), 'warning', 7000); return; }
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = 'image/*';
    input.addEventListener('change', async () => {
      const file = input.files?.[0];
      if (!file) return;
      try {
        applyUri(await qr.scanFile(file));
        banner(t('dialoge.eintrag.meldungen.qrUebernommen'), 'success');
      } catch (err) { banner(err.message, 'error'); }
    });
    input.click();
  });

  document.getElementById('dlg-show-qr')?.addEventListener('click', async () => {
    const secret = loaded ? field.value.trim() : await vault.revealSecret(entry.totpToken);
    if (!secret) { banner(t('dialoge.eintrag.meldungen.keinSecret'), 'warning'); return; }

    const uri = secret.startsWith('otpauth://') ? secret : buildOtpauth({
      name: document.getElementById('fld-name')?.value || t('dialoge.eintrag.totp.kontoName'),
      issuer: document.getElementById('fld-url')?.value || '',
      secret,
      digits: Number(document.getElementById('fld-digits')?.value || 6),
      period: Number(document.getElementById('fld-period')?.value || 30),
      algorithm: document.getElementById('fld-algorithm')?.value || 'SHA1'
    });

    await showQrDialog(uri, document.getElementById('fld-name')?.value || 'TOTP');
  });
}

/** Zeigt einen QR-Code in einem eigenen Fenster — nur zum Ansehen. */
export async function showQrDialog(uri, title) {
  await dialog({
    title: t('dialoge.eintrag.qr.titel', { name: esc(title) }),
    content: `
      <div class="qr-output" id="qr-export"><p class="empty-state">${t('dialoge.eintrag.qr.wirdErzeugt')}</p></div>
      <p class="dlg-note">${t('dialoge.eintrag.qr.hinweis')}</p>`,
    // Keine Fußzeile; Schließen über das Kreuz oben.
    confirmText: null,
    cancelText: t('allgemein.knoepfe.schliessen'),
    barRight: { icon: '<span class="msr">close</span>', title: t('allgemein.knoepfe.schliessen'), action: 'cancel' },
    onInsert: () => queueMicrotask(async () => {
      const out = document.getElementById('qr-export');
      if (!out) return;
      out.innerHTML = '';
      await qr.renderQr(out, uri, {
        dots: resolvedColor('primary', 700),
        corners: resolvedColor('primary', 900),
        background: '#ffffff'
      });
    })
  });
}

function scannerHint() {
  return isTauri
    ? t('dialoge.eintrag.scan.keineDekodierung')
    : t('dialoge.eintrag.scan.browserOhneQr');
}

/**
 * Kamera-Scan in einem eigenen Dialog.
 *
 * Bei erkanntem Code leuchtet der Rahmen auf und der Dialog schließt sich
 * selbst. Abbrechen über das Kreuz oben rechts; es gibt keine Fußzeile.
 */
export async function scanWithCamera({ zurueck = null } = {}) {
  let controller = null;
  let resolved = null;

  await dialog({
    title: t('dialoge.eintrag.scan.titel'),
    content: `<div class="qr-scanner">
        <div class="qr-frame">
          <video id="qr-video" muted playsinline></video>
          <div class="qr-sucher"></div>
          <div class="qr-check"><span class="msr">check</span></div>
        </div>
        <p class="qr-hint" id="qr-hint">${t('dialoge.eintrag.scan.rahmen')}</p>
        <button type="button" class="button" id="qr-photo"><span class="msr">photo_camera</span>&nbsp;${t('dialoge.eintrag.scan.foto')}</button>
      </div>`,
    confirmText: null,
    cancelText: t('allgemein.knoepfe.abbrechen'),
    barRight: { icon: '<span class="msr">close</span>', title: t('allgemein.knoepfe.abbrechen'), action: 'cancel' },
    onBack: zurueckZu(zurueck),
    onInsert: () => queueMicrotask(async () => {
      const video = document.getElementById('qr-video');
      const hint = document.getElementById('qr-hint');
      if (!video) return;

      // Ausweichweg für dichte Codes: Foto über die Kamera-App, danach
      // derselbe Ablauf wie bei einem Treffer.
      document.getElementById('qr-photo')?.addEventListener('click', () => {
        // Die Kamera-App benötigt die Kamera; die Vorschau wird gestoppt.
        controller?.stop();
        const input = document.createElement('input');
        input.type = 'file';
        input.accept = 'image/*';
        input.setAttribute('capture', 'environment');
        input.addEventListener('change', async () => {
          const file = input.files?.[0];
          if (!file) return;
          if (hint) hint.textContent = t('dialoge.eintrag.scan.fotoWirdAusgewertet');
          try {
            resolved = await qr.scanPhoto(file);
            controller?.stop();
            video.closest('.qr-scanner')?.classList.add('found');
            navigator.vibrate?.(40);
            await new Promise(r => setTimeout(r, 650));
            closeHostDialog(video, true);
          } catch (err) {
            if (hint) hint.textContent = err.message;
          }
        });
        input.click();
      });

      try {
        controller = await qr.scanCamera(video);
        const found = await controller.promise;
        if (resolved) return;          // bereits über das Foto erkannt
        resolved = found;
        if (hint) hint.textContent = t('dialoge.eintrag.scan.erkannt');
        video.closest('.qr-scanner')?.classList.add('found');
        navigator.vibrate?.(40);
        // Aufleuchten kurz anzeigen, dann schließen.
        await new Promise(r => setTimeout(r, 650));
        closeHostDialog(video, true);
      } catch (err) {
        if (hint && err.message !== 'abgebrochen') hint.textContent = err.message.startsWith("Auswertung") ? err.message : t('dialoge.eintrag.scan.kameraFehlt', { fehler: err.message });
      }
    })
  });

  controller?.stop();
  if (!resolved) throw new Error('abgebrochen');
  return resolved;
}

/* ---------- Anhänge ----------
   Dateien werden über den Dialog des Betriebssystems ausgewählt (kein
   `<input type="file">`). Der Kern liest sie ein und legt sie in seinem
   Zwischenspeicher ab; der Webview erhält nur Name, Art, Größe und einen
   Verweis, nie den Inhalt. Geschrieben wird beim Speichern des Eintrags:
   `vault_save_entry` löst die Verweise auf. */

function wireAttachments() {
  const button = document.getElementById('btn-attach');
  if (!button) return;

  renderAttachments();

  document.getElementById('btn-new-file')?.addEventListener('click', createEmptyFile);

  button.addEventListener('click', async () => {
    button.disabled = true;
    try {
      await addStagedAttachments(await vault.pickAttachments());
      renderAttachments();
    } catch (err) {
      banner(t('dialoge.eintrag.meldungen.anhaengenFehlgeschlagen', { fehler: err.message }), 'error', 6000);
    } finally {
      button.disabled = false;
    }
  });
}

/**
 * Nimmt eingelesene Anhänge in den offenen Dialog auf.
 *
 * Gemeinsamer Weg für den Auswahldialog und das Ablegen aufs Fenster.
 */
export async function addStagedAttachments(picked = []) {
  for (const att of picked) {
    // Der Name ist in KDBX der Schlüssel des Anhangs; gleiche Namen
    // ersetzen einander, daher Rückfrage.
    if (state.dialogAttachments.some(a => a.name === att.name)) {
      banner(t('dialoge.eintrag.meldungen.schonAngehaengt', { name: att.name }), 'warning', 4000);
      continue;
    }
    // Inhalt für die Vorschau holen, wie bei gespeicherten Anhängen in `loadAttachments`.
    const stored = await vault.attachmentData(att.ref);
    state.dialogAttachments.push({ ...att, data: stored?.data ?? '' });
  }
}

/**
 * Dateien, die aufs Fenster gezogen werden.
 *
 * Tauri fängt das Ablegen vor dem Webview ab; der Kern liest die Dateien
 * ein und meldet nur Verweise (siehe lib.rs). Bei offenem Eintrag werden
 * sie dort angehängt, sonst entsteht eine neue Dateiablage.
 */
export async function bindFileDrops() {
  const dragging = on => {
    if (on) document.body.dataset.dragging = 'true';
    else delete document.body.dataset.dragging;
  };

  await listen('tauri://drag-enter', () => { if (!state.locked) dragging(true); });
  await listen('tauri://drag-leave', () => dragging(false));
  await listen('tauri://drag-drop', () => dragging(false));

  await listen('attachments-dropped', async ev => {
    dragging(false);
    const { staged = [], error = null } = ev?.payload ?? {};

    if (error) { banner(error, 'error', 6000); return; }
    if (!staged.length || state.locked) return;

    if (entryMode()) {
      await addStagedAttachments(staged);
      renderAttachments();
      return;
    }
    openEntryDialog(null, {}, { mode: 'files', files: staged });
  });
}

export function renderAttachments() {
  const grid = document.getElementById('dlg-attachments');
  const count = document.getElementById('dlg-att-count');
  if (!grid) return;

  if (count) count.textContent = state.dialogAttachments.length;

  if (entryMode() === 'files') { renderFileList(grid); return; }
  grid.removeAttribute('data-layout');

  if (!state.dialogAttachments.length) {
    grid.innerHTML = `<p class="empty-state" style="grid-column:1/-1;padding:1rem">${t('dialoge.eintrag.anhaenge.keine')}</p>`;
    return;
  }

  grid.innerHTML = state.dialogAttachments.map((a, i) => {
    const kind = preview.kindOf(a);
    const thumb = kind === 'image'
      ? `<img src="${a.data}" alt="${esc(a.name)}">`
      : (kind === 'text' || kind === 'markdown')
        ? `<div class="attachment-text" data-snippet="${i}">…</div>`
        : `<span class="msr">${preview.iconFor(a)}</span>`;

    return `
      <div class="attachment" data-open-att="${i}" title="${esc(t('dialoge.eintrag.anhaenge.zumAnzeigen', { name: a.name }))}">
        <div class="attachment-preview">${thumb}</div>
        <div class="attachment-meta">
          <span class="attachment-name">${esc(a.name)}</span>
          <span class="attachment-size">${formatBytes(a.size)}</span>
        </div>
        <button type="button" class="attachment-remove" data-remove="${i}" title="${t('dialoge.eintrag.anhaenge.entfernen')}"><span class="msr">close</span></button>
      </div>`;
  }).join('');

  grid.querySelectorAll('[data-remove]').forEach(btn => btn.addEventListener('click', ev => {
    ev.stopPropagation();
    state.dialogAttachments.splice(Number(btn.dataset.remove), 1);
    renderAttachments();
  }));

  grid.querySelectorAll('[data-open-att]').forEach(el => el.addEventListener('click', () =>
    openAttachmentViewer(state.dialogAttachments[Number(el.dataset.openAtt)])));

  // Textausschnitte asynchron nachladen
  grid.querySelectorAll('[data-snippet]').forEach(async el => {
    const snippet = await preview.textSnippet(state.dialogAttachments[Number(el.dataset.snippet)], 120);
    el.textContent = snippet || t('dialoge.eintrag.anhaenge.leer');
  });
}

/**
 * Dateiablage: eine Zeile je Datei. Ein Klick zeigt die Datei, der Knopf
 * rechts lädt sie herunter (mit derselben Warnung wie in der Vorschau).
 */
function renderFileList(grid) {
  grid.dataset.layout = 'list';

  if (!state.dialogAttachments.length) {
    grid.innerHTML = `<div class="file-drop">
      <span class="msr">upload_file</span>
      <strong>${t('dialoge.eintrag.anhaenge.dateienKeine')}</strong>
      <small>${t('dialoge.eintrag.anhaenge.dateienHinweis')}</small>
    </div>`;
    return;
  }

  grid.innerHTML = state.dialogAttachments.map((a, i) => `
    <div class="file-row" data-open-att="${i}" title="${esc(t('dialoge.eintrag.anhaenge.zumAnzeigen', { name: a.name }))}">
      <span class="msr file-icon">${preview.iconFor(a)}</span>
      <span class="file-text">
        <strong>${esc(a.name)}</strong>
        <small>${formatBytes(a.size ?? 0)}${String(a.ref).startsWith('staged:') ? ` · ${t('dialoge.eintrag.anhaenge.nochNichtGespeichert')}` : ''}</small>
      </span>
      <button type="button" class="button" data-shape="round no-background" data-save-att="${i}" title="${t('dialoge.eintrag.anhaenge.herunterladen')}" aria-label="${t('dialoge.eintrag.anhaenge.herunterladen')}"><span class="msr">download</span></button>
      <button type="button" class="button" data-shape="round no-background" data-remove="${i}" title="${t('dialoge.eintrag.anhaenge.entfernenLang')}" aria-label="${t('dialoge.eintrag.anhaenge.entfernenLang')}"><span class="msr">delete</span></button>
    </div>`).join('');

  grid.querySelectorAll('[data-remove]').forEach(btn => btn.addEventListener('click', ev => {
    ev.stopPropagation();
    state.dialogAttachments.splice(Number(btn.dataset.remove), 1);
    renderAttachments();
  }));

  grid.querySelectorAll('[data-save-att]').forEach(btn => btn.addEventListener('click', ev => {
    ev.stopPropagation();
    downloadWithWarning(state.dialogAttachments[Number(btn.dataset.saveAtt)]);
  }));

  grid.querySelectorAll('[data-open-att]').forEach(el => el.addEventListener('click', () =>
    openAttachmentViewer(state.dialogAttachments[Number(el.dataset.openAtt)])));
}

/** Endung eines Dateinamens, klein geschrieben, oder ''. */
function endungVon(name) {
  const punkt = name.lastIndexOf('.');
  return punkt > 0 ? name.slice(punkt + 1).toLowerCase() : '';
}

/**
 * Ändert ein neuer Name die Endung (und damit den Dateityp), muss das
 * bestätigt werden. Ergebnis: der Name, der gilt — der neue oder der neue
 * mit der alten Endung.
 */
async function endungPruefen(alt, neu) {
  const vorher = endungVon(alt);
  if (!vorher || endungVon(neu) === vorher) return neu;

  const altEndung = alt.slice(alt.lastIndexOf('.'));
  const res = await dialog({
    title: t('dialoge.eintrag.viewer.typWarnung.titel'),
    type: 'warning',
    content: t('dialoge.eintrag.viewer.typWarnung.text', { alt: esc(alt), neu: esc(neu) }),
    confirmText: t('dialoge.eintrag.viewer.typWarnung.aendern'),
    cancelText: t('dialoge.eintrag.viewer.typWarnung.behalten', { endung: esc(altEndung) })
  });
  if (res?.submit ?? res) return neu;
  // Alte Endung behalten: die neue (falls es eine gab) durch die alte ersetzen.
  const punkt = neu.lastIndexOf('.');
  return (punkt > 0 ? neu.slice(0, punkt) : neu) + altEndung;
}

/* ---------- Anhang-Vorschau ----------
   Ein userDialog im Vollbild: oben links die Knöpfe, in der Mitte der
   Dateiname (zugleich Knopf zum Umbenennen), rechts das Kreuz, darunter die
   Datei. Es gibt keine Fußzeile. Breite, Höhe und Rundung sind Variablen
   der Bibliothek; `#file-viewer` setzt sie auf Vollbild. Die Vorschau ist
   modal über dem Eintrag, Escape schließt nur sie.

   Textdateien lassen sich bearbeiten, jede Datei umbenennen. Bei einem
   bereits gespeicherten Eintrag geht beides sofort in die Datenbank, bei
   einem neuen erst mit dessen „Speichern". */

/**
 * Schreibt einen Anhang des offenen Eintrags sofort in die Datenbank, falls
 * der Eintrag schon gespeichert ist. Sonst bleibt der Verweis, wie er ist,
 * und „Speichern" im Eintrag nimmt ihn mit. Liefert den gültigen Verweis.
 */
async function persistAttachment(name, ref, previous) {
  if (!state.dialogEntryId) return ref;
  return vault.writeAttachment({ entryId: state.dialogEntryId, name, ref, previous });
}

/** Dateiarten, die als Text bearbeitet werden können. */
const EDITABLE_KINDS = new Set(['text', 'markdown']);

export async function openAttachmentViewer(att, { edit = false } = {}) {
  if (!att) return;
  if (state.dialogEntryId) markUsed(state.dialogEntryId);

  let viewer = null;          // der Dialog, sobald er im Dokument steht
  let cleanup = () => {};
  let closed = false;
  let editor = null;          // Textfeld, solange bearbeitet wird
  let original = '';

  const $v = sel => viewer?.querySelector(sel);
  // Die Knöpfe oben links in der Reihenfolge, in der sie unten angemeldet
  // sind: 0 Bearbeiten, 1 Anzeigen, 2 Übernehmen, 3 Herunterladen.
  const knopf = i => viewer?.querySelector(`[data-bar="left:${i}"]`);
  const body = () => $v('.file-viewer-body');
  const nameInput = () => $v('.file-viewer-rename');

  const editable = () => EDITABLE_KINDS.has(preview.kindOf(att));
  const dirty = () => Boolean(editor) && editor.value !== original;

  /** Knöpfe passend zur Ansicht: Bearbeiten — oder Anzeigen und Speichern. */
  const showButtons = () => {
    if (!viewer) return;
    knopf(0).hidden = Boolean(editor) || !editable();
    knopf(1).hidden = !editor;
    knopf(2).hidden = !editor;
  };

  const showName = () => {
    $v('.file-viewer-name strong').textContent = att.name;
    $v('.file-viewer-name').title = t('dialoge.eintrag.viewer.umbenennenTitel', { name: att.name });
  };

  const showPreview = async () => {
    cleanup();
    cleanup = () => {};
    editor = null;
    showButtons();
    body().innerHTML = `<p class="empty-state">${t('dialoge.eintrag.viewer.wirdGeladen')}</p>`;
    const release = await preview.renderPreview(body(), att, { nachbarn: state.dialogAttachments ?? [] });
    if (closed) release(); else cleanup = release;
  };

  const showEditor = async () => {
    if (editor || !editable()) return;
    original = await preview.asText(att);
    cleanup();
    cleanup = () => {};
    body().innerHTML = '';
    editor = document.createElement('textarea');
    editor.className = 'file-editor';
    editor.spellcheck = false;
    editor.value = original;
    body().append(editor);
    showButtons();
    editor.focus();
  };

  /** Schreibt den bearbeiteten Text in den Eintrag. Bleibt im Bearbeiten. */
  const saveEdit = async () => {
    if (!dirty()) return true;
    const text = editor.value;

    try {
      const staged = await vault.stageContent(att.name, text);
      const stored = await vault.attachmentData(staged.ref);
      const ref = await persistAttachment(att.name, staged.ref, att.name);
      Object.assign(att, { ref, type: staged.type, size: staged.size, data: stored?.data ?? '' });
      original = text;
      renderAttachments();
      return true;
    } catch (err) {
      banner(t('dialoge.eintrag.viewer.speichernFehlgeschlagen', { fehler: err.message }), 'error', 6000);
      return false;
    }
  };

  /**
   * Fragt vor dem Verlassen des Bearbeitens nach ungespeicherten Änderungen:
   * Ja speichert, Nein verwirft. Scheitert das Speichern, bleibt der Editor offen.
   */
  const confirmLeave = async () => {
    if (!dirty()) return true;
    const res = await dialog({
      title: t('dialoge.eintrag.viewer.aenderungenSpeichern'),
      content: t('dialoge.eintrag.viewer.wurdeBearbeitet', { name: esc(att.name) }),
      confirmText: t('dialoge.eintrag.knoepfe.ja'),
      cancelText: t('dialoge.eintrag.knoepfe.nein')
    });
    if (res?.submit) return saveEdit();
    original = editor.value;   // verworfen
    return true;
  };

  /**
   * Das Kreuz oben rechts fragt bei ungespeicherten Änderungen nach und
   * schließt dann selbst über `uDFinish` (statt über die Aktion 'cancel').
   */
  const requestClose = async () => {
    if (await confirmLeave()) viewer.uDFinish('cancel');
  };

  const startRename = () => {
    const feld = nameInput();
    feld.value = att.name;
    $v('.file-viewer-name').hidden = true;
    feld.hidden = false;
    feld.focus();
    // Nur den Namen vor der Endung markieren, wie im Dateimanager.
    const dot = att.name.lastIndexOf('.');
    feld.setSelectionRange(0, dot > 0 ? dot : att.name.length);
  };

  const finishRename = async (apply) => {
    const feld = nameInput();
    if (feld.hidden) return;
    let next = feld.value.trim();
    feld.hidden = true;
    $v('.file-viewer-name').hidden = false;
    if (!apply || next === att.name) return;

    if (!next || /[\\/]/.test(next)) {
      banner(t('dialoge.eintrag.viewer.nameUngueltig'), 'warning');
      return;
    }
    // Die Endung bestimmt den Dateityp; eine andere nur nach Rückfrage.
    next = await endungPruefen(att.name, next);
    if (next === att.name) return;

    if (state.dialogAttachments.some(a => a !== att && a.name === next)) {
      banner(t('dialoge.eintrag.meldungen.nameVergeben', { name: next }), 'warning');
      return;
    }

    // Die Endung bestimmt die Art der Vorschau (z. B. .md zu .txt: reiner Text).
    try {
      att.ref = await persistAttachment(next, att.ref, att.name);
    } catch (err) {
      banner(t('dialoge.eintrag.viewer.umbenennenFehlgeschlagen', { fehler: err.message }), 'error', 6000);
      return;
    }
    att.name = next;
    att.type = preview.typeFromName(next);
    showName();
    renderAttachments();
    if (editor) showButtons(); else showPreview();
  };

  await dialog({
    id: 'file-viewer',
    // Am Handy ganzer Bildschirm, am Rechner rechts mit Griff zum Breiterziehen.
    position: { small: 'full', wide: 'right' },
    // Der Titel ist der Dateiname und zugleich der Umbenennen-Knopf.
    title: `<span class="file-viewer-title">
        <button type="button" class="file-viewer-name" data-viewer-rename title="${t('dialoge.eintrag.viewer.umbenennen')}"><strong></strong><span class="msr">edit</span></button>
        <input type="text" class="file-viewer-rename" hidden aria-label="${t('dialoge.eintrag.viewer.dateiname')}">
      </span>`,
    content: `<div class="file-viewer-body"></div>`,
    confirmText: null,
    cancelText: t('allgemein.knoepfe.schliessen'),
    barLeft: [
      { icon: '<span class="msr">edit_note</span>', title: t('dialoge.eintrag.viewer.bearbeiten'), onClick: showEditor },
      { icon: '<span class="msr">visibility</span>', title: t('dialoge.eintrag.allgemein.anzeigen'), onClick: async () => { if (await confirmLeave()) showPreview(); } },
      { icon: '<span class="msr">check</span>', title: t('dialoge.eintrag.knoepfe.speichern'), onClick: saveEdit },
      { icon: '<span class="msr">download</span>', title: t('dialoge.eintrag.anhaenge.herunterladen'), onClick: async () => { if (await confirmLeave()) downloadWithWarning(att); } }
    ],
    barRight: { icon: '<span class="msr">close</span>', title: t('allgemein.knoepfe.schliessen'), onClick: requestClose },
    onInsert: id => {
      viewer = document.getElementById(String(id));

      // Escape bricht zuerst das Umbenennen ab, sonst wirkt es wie das Kreuz.
      // Der Handler läuft vor dem der Bibliothek und stoppt ihn, damit erst
      // nach ungespeicherten Änderungen gefragt wird.
      viewer.addEventListener('cancel', ev => {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        if (!nameInput().hidden) finishRename(false);
        else requestClose();
      });
      viewer.addEventListener('close', () => { closed = true; cleanup(); });

      $v('[data-viewer-rename]').addEventListener('click', startRename);
      nameInput().addEventListener('keydown', ev => {
        if (ev.key === 'Enter') { ev.preventDefault(); finishRename(true); }
      });
      nameInput().addEventListener('blur', () => finishRename(true));

      showName();
      showButtons();
      // Inhalt laden, sobald der Dialog steht.
      queueMicrotask(() => (edit && editable()) ? showEditor() : showPreview());
    }
  });
}

/** Dateiarten für „Neue Datei" — Endung, Anzeige und was anfangs drinsteht. */
function neueDateiArten() {
  return [
    { ext: 'md', label: 'Markdown (.md)', content: name => `# ${name}\n\n` },
    { ext: 'txt', label: t('dialoge.eintrag.neueDatei.arten.text'), content: () => '' },
    { ext: 'html', label: 'HTML (.html)', content: name => `<!DOCTYPE html>\n<html lang="de">\n<head>\n  <meta charset="utf-8">\n  <title>${name}</title>\n</head>\n<body>\n\n</body>\n</html>\n` },
    { ext: 'json', label: 'JSON (.json)', content: () => '{\n  \n}\n' },
    { ext: 'csv', label: t('dialoge.eintrag.neueDatei.arten.tabelle'), content: () => '' },
    { ext: 'yml', label: 'YAML (.yml)', content: () => '' }
  ];
}

/**
 * Legt eine leere Textdatei im offenen Eintrag an und öffnet sie gleich
 * zum Bearbeiten.
 *
 * Schreibt der Nutzer selbst eine Endung in den Namen, gilt die — die
 * Auswahl ist nur die Vorgabe.
 */
export async function createEmptyFile() {
  const arten = neueDateiArten();
  const res = await dialog({
    title: t('dialoge.eintrag.neueDatei.titel'),
    content: `
      <div class="dlg-field">
        <label for="fld-new-file-name">${t('dialoge.eintrag.felder.name')}</label>
        <div class="dlg-input-row"><input id="fld-new-file-name" type="text" name="newFileName" placeholder="${t('dialoge.eintrag.neueDatei.platzhalter')}" required></div>
      </div>
      <div class="dlg-field">
        <label for="fld-new-file-type">${t('dialoge.eintrag.neueDatei.art')}</label>
        <div class="dlg-input-row">
          <select id="fld-new-file-type" name="newFileType" data-sp-picker data-sp-search="false">
            ${arten.map(a => `<option value="${a.ext}">${a.label}</option>`).join('')}
          </select>
        </div>
      </div>`,
    confirmText: t('dialoge.eintrag.knoepfe.anlegen'),
    cancelText: t('allgemein.knoepfe.abbrechen'),
    onInsert: () => queueMicrotask(() => document.getElementById('fld-new-file-name')?.focus())
  });
  if (!res?.submit) return;

  const base = String(res.data?.newFileName ?? '').trim();
  const type = arten.find(a => a.ext === res.data?.newFileType) ?? arten[0];
  if (!base) return;

  const hasExtension = /\.[a-z0-9]{1,8}$/i.test(base);
  const name = hasExtension ? base : `${base}.${type.ext}`;
  const title = name.replace(/\.[^.]+$/, '');

  if (state.dialogAttachments.some(a => a.name === name)) {
    banner(`„${name}“ gibt es in diesem Eintrag schon.`, 'warning');
    return;
  }

  try {
    const staged = await vault.stageContent(name, hasExtension ? '' : type.content(title));
    await addStagedAttachments([staged]);
    renderAttachments();
    openAttachmentViewer(state.dialogAttachments.find(a => a.ref === staged.ref), { edit: true });
  } catch (err) {
    banner(t('dialoge.eintrag.meldungen.anlegenFehlgeschlagen', { fehler: err.message }), 'error', 6000);
  }
}
