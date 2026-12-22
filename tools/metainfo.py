#!/usr/bin/env python3
"""
Schreibt Kurzbeschreibung, Beschreibung und Screenshots in die Metainfo
(flatpak/ und appdata/linux/), in allen Sprachen der Store-Texte.

Quellen:
- appdata/store/<locale>/short_description.txt  → <summary>
- appdata/store/<locale>/full_description.txt   → <description>
- tools/takeshots.json, Einträge in `compose` mit `caption` → <screenshots>
  (Bild aus appdata/store/de-DE/images/…, Beschriftung je Sprache; nur die
  deutschen Bilder sind eingecheckt)

Ohne xml:lang steht Englisch (en-US), wie AppStream es erwartet; die übrigen
Sprachen tragen ihr xml:lang. Alles außerhalb der drei Blöcke bleibt, wie es ist.

    tools/metainfo.py           schreibt beide Dateien
    tools/metainfo.py --check   meldet nur, ob sie aktuell sind (Rückgabe 1, wenn nicht)
"""

import json
import pathlib
import re
import sys
from xml.sax.saxutils import escape

WURZEL = pathlib.Path(__file__).resolve().parent.parent
STORE = WURZEL / 'appdata' / 'store'
TAKESHOTS = WURZEL / 'tools' / 'takeshots.json'
ZIELE = [WURZEL / 'flatpak' / 'de.wuefl.wkeepass.metainfo.xml',
         WURZEL / 'appdata' / 'linux' / 'de.wuefl.wkeepass.metainfo.xml']
BILDER = 'https://raw.githubusercontent.com/zipferlacke/keepass/main/appdata/store/de-DE/images/{pfad}'

# Store-Locale → xml:lang; None ist die Vorgabe ohne Attribut.
SPRACHEN = {'en-US': None, 'de-DE': 'de', 'en-GB': 'en_GB', 'fr-FR': 'fr', 'da-DK': 'da',
            'no-NO': 'nb', 'pl-PL': 'pl', 'sv-SE': 'sv'}

PUNKT = re.compile(r'^\s*[•\-*]\s+')
URL = re.compile(r':?\s*https?://\S+')


def attr(lang):
    return f' xml:lang="{lang}"' if lang else ''


def lies(locale, name):
    return (STORE / locale / name).read_text(encoding='utf-8').strip()


def beschreibung(text, lang, einzug):
    """Absätze werden <p>, Zeilen mit „•“ werden Punkte einer <ul>."""
    zeilen = []
    for block in re.split(r'\n\s*\n', text):
        punkte = []
        for zeile in (z.strip() for z in block.splitlines() if z.strip()):
            if PUNKT.match(zeile):
                punkte.append(PUNKT.sub('', zeile))
                continue
            if punkte:
                zeilen += ul(punkte, lang, einzug)
                punkte = []
            zeilen.append(f'{einzug}<p{attr(lang)}>{escape(ohne_url(zeile))}</p>')
        if punkte:
            zeilen += ul(punkte, lang, einzug)
    return zeilen


def ohne_url(zeile):
    """AppStream will keine Adressen im Text; die Quelle steht in <url type="vcs-browser">."""
    rest = URL.sub('', zeile).rstrip()
    return rest if rest == zeile or rest.endswith(('.', '!', '?')) else rest + '.'


def ul(punkte, lang, einzug):
    return ([f'{einzug}<ul>']
            + [f'{einzug}  <li{attr(lang)}>{escape(p)}</li>' for p in punkte]
            + [f'{einzug}</ul>'])


def screenshots(einzug):
    cfg = json.loads(TAKESHOTS.read_text(encoding='utf-8'))
    zeilen = [f'{einzug}<screenshots>']
    erstes = True
    for bild in cfg['compose']:
        caption = bild.get('caption')
        if not caption:
            continue
        pfad = bild['out'].split('/images/', 1)[1]
        art = ' type="default"' if erstes else ''
        zeilen.append(f'{einzug}  <screenshot{art}>')
        zeilen.append(f'{einzug}    <image>{escape(BILDER.format(pfad=pfad))}</image>')
        for locale, lang in SPRACHEN.items():
            zeilen.append(f'{einzug}    <caption{attr(lang)}>{escape(caption[locale])}</caption>')
        zeilen.append(f'{einzug}  </screenshot>')
        erstes = False
    zeilen.append(f'{einzug}</screenshots>')
    return zeilen


def bloecke(einzug):
    summary = [f'{einzug}<summary{attr(lang)}>{escape(lies(locale, "short_description.txt"))}</summary>'
               for locale, lang in SPRACHEN.items()]
    desc = [f'{einzug}<description>']
    for locale, lang in SPRACHEN.items():
        desc += beschreibung(lies(locale, 'full_description.txt'), lang, einzug + '  ')
    desc.append(f'{einzug}</description>')
    return {'summary': summary, 'description': desc, 'screenshots': screenshots(einzug)}


def ersetze(xml):
    einzug = re.search(r'^(\s*)<summary', xml, re.M).group(1)
    neu = bloecke(einzug)
    # Alle <summary …>-Zeilen (auch übersetzte) durch die neuen ersetzen
    xml = re.sub(r'(?:^[ \t]*<summary[^>]*>.*?</summary>\n)+',
                 lambda _: '\n'.join(neu['summary']) + '\n', xml, count=1, flags=re.M)
    for tag in ('description', 'screenshots'):
        xml = re.sub(rf'^[ \t]*<{tag}>.*?</{tag}>[ \t]*$',
                     lambda _: '\n'.join(neu[tag]), xml, count=1, flags=re.M | re.S)
    return xml


def main():
    pruefen = '--check' in sys.argv[1:]
    veraltet = []
    for ziel in ZIELE:
        alt = ziel.read_text(encoding='utf-8')
        neu = ersetze(alt)
        if neu == alt:
            continue
        veraltet.append(ziel.relative_to(WURZEL))
        if not pruefen:
            ziel.write_text(neu, encoding='utf-8')
    for name in veraltet:
        print(('veraltet: ' if pruefen else 'geschrieben: ') + str(name))
    if pruefen and veraltet:
        sys.exit(1)


if __name__ == '__main__':
    main()
