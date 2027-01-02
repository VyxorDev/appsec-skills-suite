function find(pattern, text) {
  const rx = new RegExp(escapeRegExp(pattern));
  return rx.test(text);
}
