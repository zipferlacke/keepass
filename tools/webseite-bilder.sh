#!/usr/bin/env bash
#
# Bilder für die Webseite aus den Store-Bildern (appdata/store/<locale>/images/,
# von takeshots), für die aktuelle Version:
#
#   tools/webseite-bilder.sh ~/Dokumente/dev/web/wuefl/wkeepass
#
# store/<locale>/…                → die Store-Bilder unverändert (PNG); die Metainfo
#                                   (tools/metainfo.py) verweist auf sie
# img/<sprache>/handy-N-name.webp → aus phoneScreenshots/N-name.png, für die Galerie
# img/<sprache>/breit-N-name.webp → aus tenInchScreenshots/N-name.png
# img/social.png                  → Vorschau beim Teilen (de-DE)
set -euo pipefail
wurzel="$(cd "$(dirname "$0")/.." && pwd)"
seite="${1:?Ordner der Webseite angeben, z. B. ~/Dokumente/dev/web/wuefl/wkeepass}"

# Sprache der Webseite → Locale der Store-Bilder
declare -A sprachen=([de]=de-DE [en]=en-GB [fr]=fr-FR [da]=da-DK [nb]=no-NO [pl]=pl-PL [sv]=sv-SE)

for ordner in "$wurzel"/appdata/store/*/images; do
  locale="$(basename "$(dirname "$ordner")")"
  rm -rf "$seite/store/$locale"
  mkdir -p "$seite/store/$locale"
  cp -r "$ordner/." "$seite/store/$locale/"
  echo "store/$locale: $(find "$seite/store/$locale" -name '*.png' | wc -l) Bilder"
done

for sprache in "${!sprachen[@]}"; do
  bilder="$wurzel/appdata/store/${sprachen[$sprache]}/images"
  mkdir -p "$seite/img/$sprache"
  for art in phoneScreenshots:handy tenInchScreenshots:breit; do
    for f in "$bilder/${art%%:*}"/*.png; do
      magick "$f" -quality 82 "$seite/img/$sprache/${art##*:}-$(basename "$f" .png).webp"
    done
  done
  echo "img/$sprache: $(ls "$seite/img/$sprache" | wc -l) Bilder"
done
cp "$wurzel/appdata/store/de-DE/images/social.png" "$seite/img/social.png"
