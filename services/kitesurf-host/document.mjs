export async function documentHtml(page, selectedNode) {
  const nodeId = selectedNode ?? (await page.call.querySelector({ selector: "html" })).nodeId;
  if (!Number.isSafeInteger(nodeId) || nodeId <= 0) throw new Error("missing document element");
  const { byteLength, outerHTMLUtf8 } = await page.call.getOuterHTML({ nodeId });
  const reader = outerHTMLUtf8.getReader();
  try {
    if (Number.isSafeInteger(byteLength) && byteLength > 64 * 1024) return null;
    if (!Number.isSafeInteger(byteLength) || byteLength < 1) {
      throw new Error("invalid document size");
    }
    const bytes = new Uint8Array(byteLength);
    let used = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength || used + value.byteLength > byteLength) throw new Error("invalid document chunk");
      bytes.set(value, used);
      used += value.byteLength;
    }
    if (used !== byteLength) throw new Error("incomplete document");
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } finally {
    await reader.cancel();
  }
}
