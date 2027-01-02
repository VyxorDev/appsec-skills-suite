function find(req, text) {
  const rx = new RegExp(req.query.pattern);
  return rx.test(text);
}
