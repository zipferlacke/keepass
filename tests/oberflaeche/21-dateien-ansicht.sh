#!/usr/bin/env bash
# Dateien und Ordner:
# - ein angetippter Ordner ist das Ziel für „+“
# - nimmt man einem Datei-Eintrag die letzte Datei, fragt die App, ob der
#   Eintrag in den Papierkorb soll
# - eine andere Endung beim Umbenennen gibt es nur nach Rückfrage
set -euo pipefail
cd "$(dirname "$0")/../.."
tests/oberflaeche/lauf.sh "#wc-skip,#online-ok,#lock-pick,#lock-unlock,input[name=pw]:::egal,.dialog_submit,\
.tile[data-view=passwords]:not([data-kind]),#entry-table tr.tv-group-row[data-folder='Einkauf'] .tv-group-content,\
#btn-add,[data-choice=manual],dialog[open] input[name=name]:::Im Einkauf,dialog[open]:has(#fld-folder) .dialog_submit,\
?#entry-table tr.tv-group-row[data-folder='Einkauf'] ~ tr[data-drag-label='Im Einkauf'],\
.app-nav button[data-view=home],.tile[data-kind=files],\
#entry-table tr.tv-group-row[data-folder='Privat'] .tv-group-content,#entry-table tr.tv-group-row[data-folder='Privat/Gesundheit'] .tv-group-content,\
[data-file-info$='000000000014'],dialog[open] [data-open-att='0'],[data-viewer-rename],.file-viewer-rename:::Impf.txt,^Enter,\
?dialog[open][data-dialog-type=warning],dialog[open][data-dialog-type=warning] .dialog_close,\
?[data-viewer-rename][title*='Impf.md'],\
#file-viewer .uD-bar-right,!#file-viewer[open],dialog[open] [data-remove='0'],dialog[open]:has(#fld-folder) .dialog_submit,\
?dialog[open][data-dialog-type=warning],dialog[open][data-dialog-type=warning] .dialog_submit,\
.app-nav button[data-view=home],.tile[data-view=passwords]:not([data-kind]),.recycle-bin summary,\
?.recycle-bin tr[data-id$='000000000014']" "${1:-}" "${2:-1200}" "${3:-900}"
