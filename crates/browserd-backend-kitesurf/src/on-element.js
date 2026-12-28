function performNodeAction(action, expectedUrl, value) {
  const el = this, doc = el.ownerDocument;
  const live = () => el.isConnected && doc === document && doc.defaultView?.document === doc &&
    doc.location.href === expectedUrl;
  if (!live()) return null;
  if (action === 'attribute') {
    const attribute = el.getAttribute(value);
    // Bound the renderer reply. The worker also checks the escaped JSON byte count.
    return attribute !== null && attribute.length > 65536 ? {tooLarge: true} : {value: attribute};
  }
  if (action === 'text') {
    const text = el.innerText != null ? el.innerText : el.textContent;
    const value = String(text || '');
    if (value.length <= 65536) return {text: value};
    let end = 65536;
    if (value.codePointAt(end - 1) > 0xffff) end--;
    let bytes = 0;
    for (const char of value) {
      const cp = char.codePointAt(0);
      bytes += cp < 128 ? 1 : cp < 2048 ? 2 : cp < 65536 ? 3 : 4;
    }
    return {text: value.slice(0, end), original_bytes: bytes};
  }
  const enabled = () => !el.disabled && !el.matches(':disabled') && el.getAttribute('aria-disabled') !== 'true';
  if (!enabled()) return null;
  const visible = () => {
    const rect = el.getBoundingClientRect();
    const left = Math.max(0, rect.left), top = Math.max(0, rect.top);
    const right = Math.min(innerWidth, rect.right), bottom = Math.min(innerHeight, rect.bottom);
    if (!(left < right && top < bottom) || !live()) return false;
    const hit = doc.elementFromPoint((left + right) / 2, (top + bottom) / 2);
    return hit === el || (hit && el.contains(hit));
  };
  if (action === 'click') {
    if (typeof el.click !== 'function') return null;
    el.scrollIntoView({block:'center',inline:'center'});
    if (!visible()) return null;
    let delivered = false;
    const capture = event => { if (event.target === el) delivered = true; };
    el.addEventListener('click', capture, true);
    try { el.click(); } finally { el.removeEventListener('click', capture, true); }
    return delivered ? {ok:true} : null;
  }
  if (action !== 'fill' || el.readOnly) return null;
  el.scrollIntoView({block:'center',inline:'center'});
  if (!visible() || !enabled()) return null;
  const focused = () => doc.activeElement === el && visible() && enabled();
  const tag = el.tagName.toUpperCase();
  if (tag === 'INPUT' || tag === 'TEXTAREA') {
    const acceptsText = () => tag === 'TEXTAREA' ||
      !['checkbox','radio','button','submit','reset','image','file','range','color','hidden'].includes(el.type);
    if (!acceptsText()) return null;
    el.focus();
    if (!focused() || !acceptsText() || el.readOnly) return null;
    const proto = tag === 'INPUT' ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
    const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
    const setter = descriptor?.set;
    if (setter) setter.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', {bubbles:true}));
    if (!live()) return null;
    el.dispatchEvent(new Event('change', {bubbles:true}));
    if (!live()) return null;
    const actual = descriptor?.get ? descriptor.get.call(el) : el.value;
    return actual === value ? {ok:true} : null;
  }
  if (!el.isContentEditable) return null;
  el.focus();
  if (!focused() || !el.isContentEditable) return null;
  el.textContent = value;
  el.dispatchEvent(new Event('input', {bubbles:true}));
  return live() && el.textContent === value ? {ok:true} : null;
}
