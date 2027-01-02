function render(el, html) {
  el.insertAdjacentHTML('beforeend', DOMPurify.sanitize(html));
}
