#!/usr/bin/env bash
# Eintragsdialog mit TOTP: Der laufende Code steht im Kopf des Abschnitts und
# groß mit Restzeit darin; der Knopf kopiert ihn. Ohne TOTP gibt es beides
# nicht. Prüft dialogs/entry.js.
set -euo pipefail
cd "$(dirname "$0")/../.."
tests/oberflaeche/lauf.sh "#wc-skip,#online-ok,#lock-pick,#lock-unlock,input[name=pw]:::egal,.dialog_submit,#recent-list tr[data-id='d1f0c4a2-0006-4000-8000-000000000006'],?dialog[open] .dlg-totp-hint,?dialog[open] .dlg-totp-code,?dialog[open] .dlg-totp-sec,#dlg-copy-totp,dialog[open] .dialog_close,!dialog.userDialog[open],#btn-add,[data-choice=manual],!dialog[open] .dlg-totp-code" "${1:-}" "${2:-1200}" "${3:-900}"
