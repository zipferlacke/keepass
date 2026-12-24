/**
 * dragmove.js — Elemente per langem Drücken verschieben und umsortieren.
 *
 * `gestures.js` aus wuefl-libs kennt nur Wischgesten, kein langes Drücken
 * und kein Ziehen; dieses Modul ist daher allgemein gehalten.
 *
 * Es nutzt Pointer Events (Maus, Finger und Stift), da die HTML5-Drag-and-
 * Drop-API auf Mobilgeräten unzuverlässig ist.
 *
 * Zwei Arten, etwas abzulegen:
 *
 *   hineinlegen  Zeiger in der Mitte eines Ziels  → onDrop(gezogen, ziel)
 *   einsortieren Zeiger am oberen/unteren Rand    → onReorder(gezogen, bezug, 'before'|'after')
 *
 * Damit eignet es sich für Ordnerstrukturen und für manuelle Reihenfolgen.
 *
 * Wann das Ziehen beginnt:
 *
 *   Maus          Taste gedrückt halten und bewegen
 *   Finger, Stift kurz halten öffnet das Menü (`menu: true`), länger halten
 *                 oder nach dem Menü weiterziehen beginnt das Verschieben
 *
 * Das Menü ist das Kontextmenü der Seite: Es kommt als `contextmenu`-Ereignis
 * am gedrückten Element an, wie ein Rechtsklick. Das eigene Kontextmenü des
 * Browsers bei langem Drücken wird auf den Elementen unterdrückt.
 *
 *   const dnd = enableDragMove(container, {
 *     itemSelector:   '[data-drag-id]',
 *     targetSelector: '[data-drop-path]',
 *     onDrop:    (dragged, target) => {},
 *     onReorder: (dragged, reference, position) => {}
 *   });
 *   dnd.destroy();   // hängt alle Zuhörer wieder ab
 *
 * Mit `menu: true` und `onMenuClose` öffnet kurzes Halten das Menü, langes
 * (`longPressMs`) zieht.
 */

const DEFAULTS = {
  itemSelector: '[data-drag-id]',
  targetSelector: null,       // null = nur umsortieren, kein Hineinlegen
  longPressMs: 450,           // Finger: so lange halten, bis das Ziehen beginnt
  menu: false,                // Finger: nach menuMs das Kontextmenü öffnen
  menuMs: 450,
  onMenuClose: () => {},      // schließt das Menü, wenn danach das Ziehen beginnt
  moveTolerance: 8,           // Toleranz für Fingerbewegung in px, ohne abzubrechen
  edgeRatio: 0.3,             // oberer/unterer Anteil eines Elements = einsortieren
  reorder: true,
  label: null,
  onDrop: () => {},
  onReorder: () => {},
  onStart: () => {},
  onEnd: () => {}
};

export function enableDragMove(container, options = {}) {
  const cfg = { ...DEFAULTS, ...options };
  const abort = new AbortController();
  const { signal } = abort;

  let pressTimer = null;
  let menuTimer = null;
  let menuShown = false;
  let pointerType = '';
  let lastTouch = 0;          // Zeitpunkt des letzten Fingerdrucks
  let dragging = false;
  let source = null;
  let ghost = null;
  let marker = null;
  let hoverTarget = null;
  let dropPlan = null;        // { mode: 'into'|'reorder', node, position }
  let startX = 0;
  let startY = 0;
  let pointerId = null;

  function clearHighlight() {
    hoverTarget?.classList.remove('drop-target');
    hoverTarget = null;
    marker?.remove();
    marker = null;
  }

  function cleanup() {
    clearTimeout(pressTimer);
    pressTimer = null;
    clearTimeout(menuTimer);
    menuTimer = null;
    menuShown = false;

    ghost?.remove();
    ghost = null;

    clearHighlight();

    source?.classList.remove('dragging');
    document.body.classList.remove('is-dragging');

    if (dragging) cfg.onEnd(source);

    dragging = false;
    source = null;
    dropPlan = null;
    pointerId = null;
  }

  /** Öffnet das Kontextmenü des gedrückten Elements wie ein Rechtsklick. */
  function openMenu(target, x, y) {
    menuShown = true;
    navigator.vibrate?.(20);
    target.dispatchEvent(new MouseEvent('contextmenu', {
      bubbles: true, cancelable: true, clientX: x, clientY: y, button: 2
    }));
  }

  /** Der Klick, der auf das Loslassen folgt, öffnet nichts. */
  function swallowNextClick() {
    const stopClick = e => { e.preventDefault(); e.stopPropagation(); };
    window.addEventListener('click', stopClick, { capture: true, once: true });
    setTimeout(() => window.removeEventListener('click', stopClick, { capture: true }), 400);
  }

  function beginDrag(ev) {
    clearTimeout(pressTimer);
    pressTimer = null;
    clearTimeout(menuTimer);
    menuTimer = null;
    if (menuShown) {
      menuShown = false;
      cfg.onMenuClose();
    }
    window.getSelection()?.removeAllRanges();
    dragging = true;
    source.classList.add('dragging');
    document.body.classList.add('is-dragging');

    ghost = document.createElement('div');
    ghost.className = 'drag-ghost';
    ghost.textContent = cfg.label
      ? cfg.label(source)
      : (source.dataset.dragLabel || source.textContent.trim().slice(0, 40));
    document.body.append(ghost);
    moveGhost(ev.clientX, ev.clientY);

    navigator.vibrate?.(15);
    cfg.onStart(source);
  }

  function moveGhost(x, y) {
    if (ghost) ghost.style.transform = `translate(${x + 12}px, ${y + 12}px)`;
  }

  function elementUnder(x, y) {
    if (ghost) ghost.style.visibility = 'hidden';
    const el = document.elementFromPoint(x, y);
    if (ghost) ghost.style.visibility = '';
    return el;
  }

  /** Entscheidet, was an dieser Stelle passieren würde. */
  function planFor(x, y) {
    const el = elementUnder(x, y);
    if (!el) return null;

    const item = cfg.reorder ? el.closest(cfg.itemSelector) : null;
    const target = cfg.targetSelector ? el.closest(cfg.targetSelector) : null;

    const usable = node => node && node !== source && !source.contains(node);

    // Ist das Element zugleich Ziel, entscheidet die Position: Mitte legt
    // hinein, Rand sortiert daneben ein.
    if (usable(item)) {
      const rect = item.getBoundingClientRect();
      const edge = rect.height * cfg.edgeRatio;
      const atTop = y < rect.top + edge;
      const atBottom = y > rect.bottom - edge;

      if (atTop || atBottom) {
        return { mode: 'reorder', node: item, position: atTop ? 'before' : 'after' };
      }
      if (!usable(target)) {
        return { mode: 'reorder', node: item, position: y < rect.top + rect.height / 2 ? 'before' : 'after' };
      }
    }

    if (usable(target)) return { mode: 'into', node: target };
    return null;
  }

  function showPlan(plan) {
    const same = dropPlan && plan &&
      dropPlan.mode === plan.mode &&
      dropPlan.node === plan.node &&
      dropPlan.position === plan.position;
    if (same) return;

    clearHighlight();
    dropPlan = plan;
    if (!plan) return;

    if (plan.mode === 'into') {
      plan.node.classList.add('drop-target');
      hoverTarget = plan.node;
      return;
    }

    marker = document.createElement('div');
    marker.className = 'drop-marker';
    const rect = plan.node.getBoundingClientRect();
    marker.style.top = `${plan.position === 'before' ? rect.top : rect.bottom}px`;
    marker.style.left = `${rect.left}px`;
    marker.style.width = `${rect.width}px`;
    document.body.append(marker);
  }

  container.addEventListener('pointerdown', ev => {
    if (ev.pointerType === 'mouse' && ev.button !== 0) return;
    if (ev.target.closest('button, input, select, textarea, a')) return;

    const item = ev.target.closest(cfg.itemSelector);
    if (!item || !container.contains(item)) return;

    source = item;
    startX = ev.clientX;
    startY = ev.clientY;
    pointerId = ev.pointerId;
    pointerType = ev.pointerType;

    // Die Maus zieht, sobald sie sich mit gedrückter Taste bewegt.
    if (pointerType === 'mouse') return;

    lastTouch = Date.now();
    const target = ev.target;
    if (cfg.menu) menuTimer = setTimeout(() => { menuTimer = null; openMenu(target, startX, startY); }, cfg.menuMs);
    pressTimer = setTimeout(() => beginDrag(ev), cfg.longPressMs);
  }, { signal });

  // Das Menü des Browsers bei langem Fingerdruck; das eigene kommt über openMenu.
  container.addEventListener('contextmenu', ev => {
    if (!ev.isTrusted || Date.now() - lastTouch > 1500) return;
    if (!ev.target.closest(cfg.itemSelector)) return;
    ev.preventDefault();
    ev.stopPropagation();
  }, { signal, capture: true });

  // Ziehen per Maus, nicht das eingebaute Ziehen von Text und Bildern
  container.addEventListener('dragstart', ev => {
    if (ev.target.closest?.(cfg.itemSelector)) ev.preventDefault();
  }, { signal });

  // Während des Ziehens und nach dem Menü scrollt der Finger die Seite nicht.
  container.addEventListener('touchmove', ev => {
    if (dragging || menuShown) ev.preventDefault();
  }, { signal, passive: false });

  container.addEventListener('pointermove', ev => {
    if (ev.pointerId !== pointerId) return;

    if (!dragging) {
      if (Math.hypot(ev.clientX - startX, ev.clientY - startY) <= cfg.moveTolerance) return;

      // Maus mit gedrückter Taste und Finger nach dem Menü: ziehen.
      if (pointerType === 'mouse' || menuShown) {
        beginDrag(ev);
      } else {
        // Bewegung vor dem Halten scrollt, statt zu ziehen
        cleanup();
        return;
      }
    }

    ev.preventDefault();
    moveGhost(ev.clientX, ev.clientY);
    showPlan(planFor(ev.clientX, ev.clientY));
  }, { signal });

  const finish = ev => {
    if (ev.pointerId !== pointerId) return;

    if (!dragging) {
      // Nach dem Menü öffnet das Loslassen nicht noch den Eintrag.
      if (menuShown) swallowNextClick();
      cleanup();
      return;
    }

    const plan = planFor(ev.clientX, ev.clientY);
    const dragged = source;
    cleanup();
    swallowNextClick();

    if (!plan) return;
    if (plan.mode === 'into') cfg.onDrop(dragged, plan.node);
    else cfg.onReorder(dragged, plan.node, plan.position);
  };

  container.addEventListener('pointerup', finish, { signal });
  container.addEventListener('pointercancel', finish, { signal });

  document.addEventListener('keydown', ev => {
    if (ev.key === 'Escape' && dragging) cleanup();
  }, { signal });

  window.addEventListener('scroll', () => { if (dragging) clearHighlight(); }, { signal, capture: true });

  return {
    destroy() {
      cleanup();
      abort.abort();
    }
  };
}
