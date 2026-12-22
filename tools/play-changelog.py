#!/usr/bin/env python3
"""
Schreibt die Versionshinweise für Google Play so, wie fastlane sie hochlädt:
appdata/store/<locale>/changelogs/<versionCode>.txt, je Block aus
appdata/store/release_notes_play.txt (<de-DE>…</de-DE>).

Der versionCode ist der von Tauri: Haupt × 1000000 + Neben × 1000 + Patch
(1.3.2 → 1003002), die Version die aus src-tauri/tauri.conf.json.

    tools/play-changelog.py           schreibt die Dateien
    tools/play-changelog.py --check   meldet nur, ob sie aktuell sind (Rückgabe 1, wenn nicht)
"""

import json
import pathlib
import re
import sys

WURZEL = pathlib.Path(__file__).resolve().parent.parent
STORE = WURZEL / 'appdata' / 'store'
QUELLE = STORE / 'release_notes_play.txt'
GRENZE = 500  # Zeichen je Sprache, Vorgabe der Play Console


def version_code():
    version = json.loads((WURZEL / 'src-tauri' / 'tauri.conf.json').read_text(encoding='utf-8'))['version']
    haupt, neben, patch = (int(x) for x in version.split('.'))
    return version, haupt * 1_000_000 + neben * 1_000 + patch


def bloecke():
    text = QUELLE.read_text(encoding='utf-8')
    return {m.group(1): m.group(2).strip()
            for m in re.finditer(r'<([a-z]{2}-[A-Z]{2})>\n(.*?)\n</\1>', text, re.S)}


def main():
    pruefen = '--check' in sys.argv[1:]
    version, code = version_code()
    hinweise = bloecke()
    fehler = []

    for ordner in sorted(p for p in STORE.iterdir() if p.is_dir()):
        locale = ordner.name
        text = hinweise.get(locale)
        if text is None:
            fehler.append(f'{locale}: kein Block in {QUELLE.name}')
            continue
        if len(text) > GRENZE:
            fehler.append(f'{locale}: {len(text)} Zeichen, erlaubt sind {GRENZE}')
        ziel = ordner / 'changelogs' / f'{code}.txt'
        if ziel.exists() and ziel.read_text(encoding='utf-8') == text + '\n':
            continue
        if pruefen:
            fehler.append(f'{locale}: {ziel.relative_to(WURZEL)} fehlt oder ist veraltet')
        else:
            ziel.parent.mkdir(exist_ok=True)
            ziel.write_text(text + '\n', encoding='utf-8')
            print(f'geschrieben: {ziel.relative_to(WURZEL)}')

    for f in fehler:
        print(f, file=sys.stderr)
    if not pruefen and not fehler:
        print(f'Version {version}, versionCode {code}: {len(hinweise)} Sprachen')
    sys.exit(1 if fehler else 0)


if __name__ == '__main__':
    main()
