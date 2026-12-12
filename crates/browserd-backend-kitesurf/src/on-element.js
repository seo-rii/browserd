function performNodeAction(action, expectedUrl, value) {
  const el = this, doc = el.ownerDocument;
  const live = () => el.isConnected && doc === document && doc.defaultView?.document === doc &&
    doc.location.href === expectedUrl;
  if (!live()) return null;
  if (action === 'attribute') return {value: el.getAttribute(value)};
  if (action === 'text') {
    const text = el.innerText != null ? el.innerText : el.textContent;
    const value = String(text || '');
    let end = Math.min(value.length, 60000);
    if (end === 60000 && value.codePointAt(end - 1) > 0xffff) end--;
    return {text: value.slice(0, end)};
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
