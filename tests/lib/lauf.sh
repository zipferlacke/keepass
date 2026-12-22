#!/usr/bin/env bash
#
# Lädt eine Seite im Browser ohne Fenster und gibt deren Konsole als Text
# aus. Zurück kommt 1, sobald eine Zeile mit ERROR dabei war.
#
#   tests/lib/lauf.sh <pfad-ab-projektwurzel> <wartesekunden> [bild.png] [breite] [hoehe]
#
# SPRACHE (z. B. SPRACHE=en-GB) setzt die Sprache des Browsers.
#
# Firefox beendet sich nur nach einem Screenshot; das Bild entsteht deshalb
# immer und wird verworfen, wenn keines gewünscht ist.
set -euo pipefail
wurzel="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$wurzel"

seite="${1:?Seite angeben}"
warten="${2:-5}"
bild="${3:-}"
breite="${4:-1200}"
hoehe="${5:-900}"
port="${PORT:-8749}"

profil="$(mktemp -d)"
protokoll="$(mktemp)"
knipsziel="${bild:-$(mktemp -u --suffix=.png)}"

if [ -n "${SPRACHE:-}" ]; then
  printf 'user_pref("intl.accept_languages", "%s");\n' "$SPRACHE" >"$profil/user.js"
fi

# Beendet einen Server aus einem abgebrochenen Lauf, der den Port belegt.
pkill -f "server[.]py $port" 2>/dev/null || true

python3 tests/lib/server.py "$port" "$warten" >"$protokoll" 2>&1 &
server=$!
trap 'kill $server 2>/dev/null || true; rm -rf "$profil"; rm -f "$protokoll"; [ -n "$bild" ] || rm -f "$knipsziel"' EXIT

# Warten, bis der Server steht
for _ in $(seq 1 30); do
  curl -sf "http://localhost:$port/" >/dev/null 2>&1 && break
  sleep 0.2
done

firefox --headless --profile "$profil" --screenshot "$knipsziel" \
        --window-size="$breite,$hoehe" "http://localhost:$port/$seite" >/dev/null 2>&1 || true

sleep 0.5
cat "$protokoll"
[ -n "$bild" ] && echo "Bild: $bild"

! grep -q '^ERROR' "$protokoll"
