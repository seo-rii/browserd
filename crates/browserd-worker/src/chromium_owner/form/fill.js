function (value) {
  const el = this, doc = el.ownerDocument;
  const live = () => el.isConnected && doc === document && doc.defaultView === globalThis;
  const tag = el.tagName;
  const control = tag === 'INPUT' || tag === 'TEXTAREA';
  const blocked = ['checkbox','radio','button','submit','reset','image','file','range','color','hidden'];
  const writable = () => live() && !el.disabled && !el.readOnly && !el.matches(':disabled') &&
    el.getAttribute('aria-disabled') !== 'true' &&
    (control ? tag !== 'INPUT' || !blocked.includes(el.type) : el.isContentEditable);
  if (!writable()) return false;
  el.scrollIntoView({ block: 'center', inline: 'center' });
  const root = el.getRootNode?.() ?? doc;
  const visible = () => {
    const rect = el.getBoundingClientRect();
    const left = Math.max(0, rect.left), top = Math.max(0, rect.top);
    const right = Math.min(innerWidth, rect.right), bottom = Math.min(innerHeight, rect.bottom);
    if (!(left < right && top < bottom) || getComputedStyle(el).visibility !== 'visible') return false;
    const hit = root.elementFromPoint((left + right) / 2, (top + bottom) / 2);
    return hit === el || (hit && el.contains(hit));
  };
  if (!visible() || !writable()) return false;
  el.focus();
  if (root.activeElement !== el || !visible() || !writable()) return false;
  if (control) {
    const proto = tag === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
    if (descriptor?.set) descriptor.set.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    if (!live()) return null;
    el.dispatchEvent(new Event('change', { bubbles: true }));
    if (!live()) return null;
    const actual = descriptor?.get ? descriptor.get.call(el) : el.value;
    return actual === value ? true : null;
  }
  el.textContent = value;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  return live() && el.textContent === value ? true : null;
}
