#!/usr/bin/env bash
# Halten mit dem Finger:
# - kurz halten auf einem Eintrag öffnet sein Menü mit „Neuer Eintrag",
#   „Neuer Ordner" und „Auswählen", nicht den Eintrag selbst
# - kurz halten auf einem Ordner öffnet das Ordnermenü
# - länger halten und ziehen verschiebt einen Eintrag in einen anderen Ordner
# - in der Dateiansicht hat eine Datei das Menü ihres Eintrags
set -euo pipefail
cd "$(dirname "$0")/../.."
tests/oberflaeche/lauf.sh "#wc-skip,#online-ok,#lock-pick,#lock-unlock,input[name=pw]:::egal,.dialog_submit,\
.tile[data-view=passwords]:not([data-kind]),\
#entry-table tr.tv-group-row[data-folder='Einkauf'] .tv-group-content,\
%#entry-table tr[data-id$='000000000008']:::600,\
?.context-menu [data-action=new-entry],?.context-menu [data-action=new-folder],?.context-menu [data-action=select],\
!dialog[open]:has(#fld-folder),\
.context-menu [data-action=select],?#selection-bar,?tr[data-id$='000000000008'][data-selected],\
%#entry-table tr.tv-group-row[data-folder='Arbeit'] .tv-group-content:::600,\
?.context-menu [data-action=folder-edit],?.context-menu [data-action=new-folder],\
^Escape,!.context-menu,\
%#entry-table tr[data-id$='000000000009']:::1100/#entry-table tr.tv-group-row[data-folder='Freizeit'] .tv-group-content,\
!.context-menu,\
#entry-table tr.tv-group-row[data-folder='Freizeit'] .tv-group-content,\
?#entry-table tr.tv-group-row[data-folder='Freizeit'] ~ tr[data-id$='000000000009'],\
.app-nav button[data-view=home],.tile[data-kind=files],\
#entry-table tr.tv-group-row[data-folder='Privat'] .tv-group-content,#entry-table tr.tv-group-row[data-folder='Privat/Gesundheit'] .tv-group-content,\
%tr[data-file-entry$='000000000014']:::600,\
?.context-menu [data-action=edit],?.context-menu [data-action=new-entry],!#file-viewer[open]" "${1:-}" "${2:-412}" "${3:-915}"
