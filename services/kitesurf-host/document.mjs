const MAX_READ_BYTES = 64 * 1024;
const encoder = new TextEncoder();

// Limit the actual JSON result, including escaping and the field name. Check the
// length first so a very large attribute never needs a full second copy.
export function inlineRead(field, value) {
  if (value === null && field === "value") return { value: null };
  if (value === null && field === "html") return { tooLarge: true };
  if (typeof value !== "string") throw new Error("invalid browserd read result");
  if (value.length > MAX_READ_BYTES) return { tooLarge: true };
  const result = { [field]: value };
  return encoder.encode(JSON.stringify(result)).byteLength > MAX_READ_BYTES ? { tooLarge: true } : result;
}

export async function documentHtml(page, selectedNode) {
  const nodeId = selectedNode ?? (await page.call.querySelector({ selector: "html" })).nodeId;
  if (!Number.isSafeInteger(nodeId) || nodeId <= 0) throw new Error("missing document element");
  const { byteLength, outerHTMLUtf8 } = await page.call.getOuterHTML({ nodeId });
  const reader = outerHTMLUtf8.getReader();
  try {
    if (Number.isSafeInteger(byteLength) && byteLength > MAX_READ_BYTES) return null;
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
