function mergeCfg(target, req) {
  return Object.assign(target, req.body);
}
