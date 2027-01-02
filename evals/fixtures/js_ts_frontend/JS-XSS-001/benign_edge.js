export function renderRich(el, rawHtml) {
  el.innerHTML = DOMPurify.sanitize(rawHtml);
}

export function renderPlain(el, rawText) {
  el.textContent = rawText;
}
