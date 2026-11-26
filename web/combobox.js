// Shared keyboard and pointer behavior for styled selection and completion.
// Focus stays on the control; aria-activedescendant identifies the active row.
export function createCombobox({control, popup, options, onSelect, editable = false}) {
  let visible = [], active = -1;
  const isOpen = () => !popup.hidden;
  const disabled = () => control.matches(':disabled');
  function close() {
    popup.hidden = true;
    control.setAttribute('aria-expanded', 'false');
    control.removeAttribute('aria-activedescendant');
    active = -1;
  }
  function highlight(index) {
    active = index;
    [...popup.querySelectorAll('[role=option]')].forEach((row, i) => {
      row.dataset.active = String(i === active);
      row.setAttribute('aria-selected', String(i === active));
    });
    const row = popup.querySelectorAll('[role=option]')[active];
    if (row) {
      control.setAttribute('aria-activedescendant', row.id);
      // Scroll only the list, not the document or its other scroll containers.
      if (row.offsetTop < popup.scrollTop) popup.scrollTop = row.offsetTop;
      else if (row.offsetTop + row.offsetHeight > popup.scrollTop + popup.clientHeight)
        popup.scrollTop = row.offsetTop + row.offsetHeight - popup.clientHeight;
    } else control.removeAttribute('aria-activedescendant');
  }
  function choose(index) {
    if (disabled() || !visible[index]) return;
    onSelect(visible[index]);
    close();
    control.focus({preventScroll: true});
  }
  function render() {
    visible = options(editable ? control.value : '');
    popup.replaceChildren();
    visible.forEach((option, index) => {
      const row = document.createElement('div');
      row.id = `${popup.id}-${index}`;
      row.className = 'combo-option';
      row.setAttribute('role', 'option');
      row.setAttribute('aria-selected', 'false');
      row.dataset.value = option.value;
      const label = document.createElement('span');
      label.className = 'combo-option-title';
      label.textContent = option.label || option.value;
      row.append(label);
      if (option.description) {
        const detail = document.createElement('small');
        detail.textContent = option.description;
        row.append(detail);
      }
      row.addEventListener('pointerdown', e => e.preventDefault());
      row.addEventListener('click', () => choose(index));
      popup.append(row);
    });
    if (!visible.length) {
      const empty = document.createElement('p');
      empty.className = 'combo-empty';
      empty.textContent = '暂无匹配模型，可直接使用当前输入的 ID。';
      popup.append(empty);
    }
    highlight(-1);
  }
  function open() {
    if (disabled()) return;
    document.dispatchEvent(new CustomEvent('llm-check-combobox-open', {detail: control}));
    render();
    const rect = control.getBoundingClientRect();
    popup.classList.toggle('above', innerHeight - rect.bottom < 220 && rect.top > 260);
    popup.hidden = false;
    control.setAttribute('aria-expanded', 'true');
    if (!editable) highlight(Math.max(0, visible.findIndex(o => o.value === control.dataset.value)));
  }
  control.addEventListener('click', () => { if (editable || !isOpen()) open(); else close(); });
  if (editable) {
    control.addEventListener('focus', open);
    control.addEventListener('input', () => { if (!control.composing) open(); });
    control.addEventListener('compositionstart', () => { control.composing = true; });
    control.addEventListener('compositionend', () => { control.composing = false; open(); });
  }
  control.addEventListener('keydown', event => {
    if (event.isComposing || disabled()) return;
    if (['ArrowDown', 'ArrowUp'].includes(event.key)) {
      event.preventDefault();
      if (!isOpen()) { open(); if (editable) highlight(event.key === 'ArrowDown' ? 0 : visible.length - 1); }
      else if (visible.length) highlight(active < 0 ? (event.key === 'ArrowDown' ? 0 : visible.length - 1) : (active + (event.key === 'ArrowDown' ? 1 : -1) + visible.length) % visible.length);
    } else if (event.key === 'Enter' || (!editable && event.key === ' ')) {
      if (!isOpen() && !editable) { event.preventDefault(); open(); }
      else if (isOpen() && active >= 0) { event.preventDefault(); choose(active); }
      else close();
    } else if (event.key === 'Escape' && isOpen()) { event.preventDefault(); event.stopPropagation(); close(); }
    else if (event.key === 'Tab') close();
    else if (!editable && isOpen() && ['Home', 'End'].includes(event.key)) {
      event.preventDefault(); highlight(event.key === 'Home' ? 0 : visible.length - 1);
    }
  });
  document.addEventListener('pointerdown', event => { if (!control.contains(event.target) && !popup.contains(event.target)) close(); });
  document.addEventListener('focusin', event => { if (event.target !== control && !popup.contains(event.target)) close(); });
  document.addEventListener('llm-check-combobox-open', event => { if (event.detail !== control) close(); });
  window.addEventListener('resize', close);
  return {close, refresh: () => { if (isOpen()) render(); }};
}
