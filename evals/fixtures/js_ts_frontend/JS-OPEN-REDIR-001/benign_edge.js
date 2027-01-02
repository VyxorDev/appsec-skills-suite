const ALLOWED_REDIRECTS = ['/home', '/docs'];
function go(next) {
  if (ALLOWED_REDIRECTS.includes(next)) window.location.href = next;
}
