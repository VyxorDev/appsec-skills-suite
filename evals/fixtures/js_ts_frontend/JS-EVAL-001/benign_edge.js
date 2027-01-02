export function parseConfig(raw) {
  const data = JSON.parse(raw);
  return Object.freeze(data);
}
