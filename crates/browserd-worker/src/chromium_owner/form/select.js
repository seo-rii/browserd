function (values) {
  const el = this, doc = el.ownerDocument;
  const live = () => el.isConnected && doc === document && doc.defaultView === globalThis;
  if (!live() || el.tagName !== 'SELECT' || el.disabled || el.matches(':disabled')) return false;
  const wanted = new Set(values);
  if (wanted.size !== values.length || (!el.multiple && wanted.size !== 1)) return false;
  const options = Array.from(el.options);
  const selected = new Set();
  // Values must identify an unambiguous set of enabled options. Validate before writing.
  for (const option of options) {
    if (!wanted.has(option.value)) continue;
    if (selected.has(option.value) || option.disabled || option.matches(':disabled')) return false;
    selected.add(option.value);
  }
  if (selected.size !== wanted.size) return false;
  if (el.multiple) {
    for (const option of options) option.selected = wanted.has(option.value);
  } else {
    el.value = values[0];
  }
  el.dispatchEvent(new Event('input', { bubbles: true }));
  if (!live()) return null;
  el.dispatchEvent(new Event('change', { bubbles: true }));
  if (!live()) return null;
  const current = Array.from(el.options).filter(option => option.selected);
  return current.length === wanted.size && current.every(option => wanted.delete(option.value))
    ? true : null;
}
