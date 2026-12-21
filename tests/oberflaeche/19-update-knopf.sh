#!/usr/bin/env bash
# Einstellungen: „Nach Updates suchen“ steht unten und meldet sich auch in
# der Demo (dort: nur in der App). Prüft pages/settings.js und data/updates.js.
set -euo pipefail
cd "$(dirname "$0")/../.."
tests/oberflaeche/lauf.sh "#wc-skip,#online-ok,#lock-pick,#lock-unlock,input[name=pw]:::egal,.dialog_submit,.app-nav button[data-view=settings],?#btn-update-check,#btn-update-check,?#notification_wrapper" "${1:-}" "${2:-1200}" "${3:-900}"
