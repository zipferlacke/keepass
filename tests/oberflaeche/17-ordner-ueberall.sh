#!/usr/bin/env bash
# Neue Ordner: „Neuer Ordner …“ im Eintragsdialog öffnet den Ordnerdialog,
# danach ist der neue Ordner im Eintrag gewählt. Ein leerer Ordner steht
# auch in der Dateiansicht. Prüft dialogs/entry.js, dialogs/folder.js und
# pages/entries.js. Zugeklappt ist ein Ordner kein Ziel mehr für „+“.
set -euo pipefail
cd "$(dirname "$0")/../.."
tests/oberflaeche/lauf.sh "#wc-skip,#online-ok,#lock-pick,#lock-unlock,input[name=pw]:::egal,.dialog_submit,.tile[data-view=passwords]:not([data-kind]),#btn-add,[data-choice=manual],dialog[open] input[name=name]:::Im neuen Ordner,#fld-folder:::/neu,?#fld-folder-name,#fld-folder-name:::Frisch,dialog[open]:has(#fld-folder-name) .dialog_submit,!#fld-folder-name,dialog[open]:has(#fld-folder) .dialog_submit,#entry-table tr.tv-group-row[data-folder='Frisch'] .tv-group-content,?#entry-table tr[data-id][data-drag-label='Im neuen Ordner'],#entry-table tr.tv-group-row[data-folder='Frisch'] .tv-group-content,#btn-add,[data-choice=folder],dialog[open] input[name=name]:::Ganz leer,dialog[open] .dialog_submit,?#entry-table tr.tv-group-row[data-folder='Ganz leer'],!#entry-table tr.tv-group-row[data-folder='Papierkorb'],.app-nav button[data-view=home],.tile[data-kind=files],!#entry-table tr.tv-group-row[data-folder='Papierkorb'],?#entry-table tr.tv-group-row[data-folder='Ganz leer'],?#entry-table tr.tv-group-row[data-folder='Frisch'],?#entry-table tr.tv-group-row[data-folder='Privat']" "${1:-}" "${2:-1200}" "${3:-900}"
