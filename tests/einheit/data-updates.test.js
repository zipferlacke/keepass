/**
 * data/updates.js — Versionsvergleich für den Hinweis auf neue Versionen.
 */
import { pruefe, gleich, wahr } from '../lib/pruef.js';
import { vergleicheVersionen, aenderungenAus, aenderungenZwischen } from '/src-ui/js/data/updates.js';

pruefe('neuere Version ist größer', () => {
  wahr(vergleicheVersionen('1.3.2', '1.3.1') > 0);
  wahr(vergleicheVersionen('1.10.0', '1.9.9') > 0);
  wahr(vergleicheVersionen('2.0.0', '1.99.99') > 0);
});

pruefe('ältere Version ist kleiner', () => {
  wahr(vergleicheVersionen('1.3.0', '1.3.1') < 0);
});

pruefe('führendes v und gleiche Version', () => {
  gleich(vergleicheVersionen('v1.3.1', '1.3.1'), 0);
  gleich(vergleicheVersionen('1.3', '1.3.0'), 0);
});

pruefe('Änderungen aus dem Release-Text', () => {
  gleich(aenderungenAus('- Erstens\n- Zweitens\n\nkein Punkt\n* Drittens'), ['Erstens', 'Zweitens', 'Drittens']);
  gleich(aenderungenAus(null), []);
  gleich(aenderungenAus('- a\n- b\n- c', 2), ['a', 'b']);
});

pruefe('Änderungen von der Webseite: nur bis zur Version auf GitHub', () => {
  const changelog = [
    { version: '1.4.0', changes: ['noch ohne Release'] },
    { version: '1.3.2', changes: ['Zweite'] },
    { version: '1.3.1', changes: ['Erste'] },
    { version: '1.3.0', changes: ['schon installiert'] },
  ];
  gleich(aenderungenZwischen(changelog, '1.3.0', '1.3.2'),
    [{ version: '1.3.2', punkte: ['Zweite'] }, { version: '1.3.1', punkte: ['Erste'] }]);
  gleich(aenderungenZwischen(changelog, '1.3.2', '1.3.2'), []);
  gleich(aenderungenZwischen(undefined, '1.0.0', '2.0.0'), []);
});
