/**
 * data/updates.js — Versionsvergleich für den Hinweis auf neue Versionen.
 */
import { pruefe, gleich, wahr } from '../lib/pruef.js';
import { vergleicheVersionen } from '/src-ui/js/data/updates.js';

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
