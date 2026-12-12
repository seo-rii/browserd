function (desired) {
  const el = this, doc = el.ownerDocument;
  const live = () => el.isConnected && doc === document && doc.defaultView === globalThis;
  const type = el.type;
  if (!live() || el.tagName !== 'INPUT' || !['checkbox','radio'].includes(type) ||
      el.disabled || el.matches(':disabled')) return false;
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'checked');
  const read = () => descriptor?.get ? descriptor.get.call(el) : el.checked;
  if (read() === desired) return true;
  if (descriptor?.set) descriptor.set.call(el, desired); else el.checked = desired;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  if (!live()) return null;
  el.dispatchEvent(new Event('change', { bubbles: true }));
  return live() && el.type === type && read() === desired ? true : null;
}
