#!/usr/bin/env bash
# Sperrbildschirm: Enter öffnet den Entsperr-Dialog, ohne Klick auf den
# Knopf. Prüft pages/tasten.js.
set -euo pipefail
cd "$(dirname "$0")/../.."
tests/oberflaeche/lauf.sh "#wc-skip,#online-ok,#lock-pick,!dialog.userDialog[open],^Enter,?dialog[open] input[name=pw]:focus,input[name=pw]:::egal,.dialog_submit" "${1:-}" "${2:-1200}" "${3:-900}"
