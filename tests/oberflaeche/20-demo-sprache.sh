#!/usr/bin/env bash
# Englische Oberfläche → die Beispieldaten sind englisch: Ordner, Papierkorb
# und der Wurzelordner, der unter „Allgemein“ gespeichert bleibt.
set -euo pipefail
cd "$(dirname "$0")/../.."
SPRACHE=en-GB tests/oberflaeche/lauf.sh "#wc-skip,#online-ok,#lock-pick,#lock-unlock,input[name=pw]:::egal,.dialog_submit,.tile[data-view=passwords]:not([data-kind]),?#entry-table tr.tv-group-row[data-folder='Work'],!#entry-table tr.tv-group-row[data-folder='Arbeit'],!#entry-table tr.tv-group-row[data-folder='Recycle Bin'],.recycle-bin summary,?.recycle-bin tr[data-id],#btn-add,[data-choice=manual],dialog[open] input[name=name]:::Root test,#fld-folder:::Allgemein,dialog[open]:has(#fld-folder) .dialog_submit,?#entry-table tr.tv-group-row[data-folder='Allgemein'] [data-drag-label='General']" "${1:-}" "${2:-1200}" "${3:-900}"
