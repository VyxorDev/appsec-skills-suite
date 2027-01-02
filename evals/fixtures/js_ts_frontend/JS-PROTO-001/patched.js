function mergeCfg(target, req) {
  const safe = sanitizeKeys(req.body);
  return Object.assign(target, safe);
}
