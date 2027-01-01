const ALLOWED_ORIGINS = ["https://app.example.com"];
export function listen(fn) {
  window.addEventListener("message", (event) => {
    if (event.origin === ALLOWED_ORIGINS[0]) fn(event.data);
  });
}
