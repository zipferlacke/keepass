/**
 * updates.js — Hinweis auf eine neuere Version.
 *
 * Fragt höchstens einmal am Tag bei GitHub nach dem neuesten Release
 * (`releases/latest`, ohne Vorabversionen) und vergleicht dessen Tag mit der
 * eigenen Version. Ist es neuer, erscheint ein Dialog mit den Änderungen aus
 * dem Release-Text und dem Weg zum Update: unter Android in den Play Store,
 * sonst zum Release auf GitHub.
 *
 * Läuft nur in der App (Tauri) und nur mit `updates.check`. Gesendet wird
 * eine einfache GET-Anfrage ohne Inhalte aus der Datenbank.
 */

import * as settings from './settings.js';
import { openLink } from './vault.js';
import { isTauri, isMobile, invoke } from '../core/platform.js';
import { dialog } from '../ui/libs.js';
import { esc } from '../core/state.js';
import { t } from '../core/i18n.js';

const RELEASE_API = 'https://api.github.com/repos/zipferlacke/keepass/releases/latest';
const RELEASES = 'https://github.com/zipferlacke/keepass/releases/latest';
const PLAY_STORE = 'https://play.google.com/store/apps/details?id=de.wuefl.wkeepass';
const TAG_MS = 86_400_000;

/**
 * Vergleicht zwei Versionen der Form 1.2.3 (ein führendes „v“ zählt nicht).
 * Ergebnis: positiv, wenn `a` neuer ist, negativ, wenn älter, sonst 0.
 */
export function vergleicheVersionen(a, b) {
  const teile = v => String(v ?? '').trim().replace(/^v/i, '').split(/[.+-]/).slice(0, 3)
    .map(x => Number.parseInt(x, 10) || 0);
  const [x, y] = [teile(a), teile(b)];
  for (let i = 0; i < 3; i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

/**
 * Die Änderungen aus dem Release-Text: Er entsteht aus dem obersten Eintrag
 * von appdata/messages.json, eine Zeile „- …“ je Änderung. Höchstens
 * `max` Punkte, als reiner Text.
 */
export function aenderungenAus(body, max = 8) {
  return String(body ?? '').split(/\r?\n/)
    .map(z => z.trim())
    .filter(z => /^[-*]\s+/.test(z))
    .map(z => z.replace(/^[-*]\s+/, ''))
    .filter(Boolean)
    .slice(0, max);
}

/** Fragt bei GitHub nach und zeigt bei einer neueren Version den Dialog. */
export async function pruefeAufUpdate() {
  if (!isTauri || !settings.get('updates.check', true)) return;
  const zuletzt = Number(settings.get('updates.lastCheck', 0)) || 0;
  if (Date.now() - zuletzt < TAG_MS) return;

  let release;
  try {
    const res = await fetch(RELEASE_API, { headers: { Accept: 'application/vnd.github+json' }, cache: 'no-store' });
    if (!res.ok) return;
    release = await res.json();
  } catch { return; }

  const neu = String(release?.tag_name ?? '').replace(/^v/i, '');
  const eigene = await invoke('plugin:app|version').catch(() => null);
  if (!neu || !eigene) return;

  // Ein anderer Dialog (etwa Konflikte) hat Vorrang; dann beim nächsten Entsperren.
  if (document.querySelector('dialog[open]:not(#notification_wrapper)')) return;
  await settings.set('updates.lastCheck', Date.now(), { silent: true });
  if (vergleicheVersionen(neu, eigene) <= 0) return;

  const aenderungen = aenderungenAus(release.body);
  const ziel = isMobile ? PLAY_STORE : (String(release.html_url ?? '').startsWith('https://') ? release.html_url : RELEASES);
  const res = await dialog({
    title: t('updates.titel', { version: esc(neu) }),
    content: `<p>${t('updates.text', { version: esc(neu), aktuell: esc(eigene) })}</p>${aenderungen.length
      ? `<p><strong>${t('updates.neu')}</strong></p><ul class="update-changes">${aenderungen.map(a => `<li>${esc(a)}</li>`).join('')}</ul>`
      : ''}`,
    confirmText: isMobile ? t('updates.playStore') : t('updates.github'),
    cancelText: t('updates.spaeter')
  });
  if (res?.submit ?? res === true) openLink(ziel).catch(() => {});
}
