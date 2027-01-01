export function sendToken(win, tok) {
  win.postMessage({ tok }, "*");
}
