#!/usr/bin/env bash
#
# Bilder der Webseite aus den Store-Bildern, je Sprache der Webseite ein Ordner:
#
#   tools/webseite-bilder.sh ~/Dokumente/dev/web/wuefl/wkeepass/img
#
# phoneScreenshots/N-name.png   → <sprache>/handy-N-name.webp
# tenInchScreenshots/N-name.png → <sprache>/breit-N-name.webp
# social.png (de-DE)            → social.png (Vorschau beim Teilen)
set -euo pipefail
wurzel="$(cd "$(dirname "$0")/.." && pwd)"
ziel="${1:?Zielordner angeben, z. B. ~/Dokumente/dev/web/wuefl/wkeepass/img}"

# Sprache der Webseite → Locale der Store-Bilder
declare -A sprachen=([de]=de-DE [en]=en-GB [fr]=fr-FR [da]=da-DK [nb]=no-NO [pl]=pl-PL [sv]=sv-SE)

for sprache in "${!sprachen[@]}"; do
  bilder="$wurzel/appdata/store/${sprachen[$sprache]}/images"
  mkdir -p "$ziel/$sprache"
  for art in phoneScreenshots:handy tenInchScreenshots:breit; do
    for f in "$bilder/${art%%:*}"/*.png; do
      name="$(basename "$f" .png)"
      magick "$f" -quality 82 "$ziel/$sprache/${art##*:}-$name.webp"
    done
  done
  echo "$sprache: $(ls "$ziel/$sprache" | wc -l) Bilder"
done
cp "$wurzel/appdata/store/de-DE/images/social.png" "$ziel/social.png"
