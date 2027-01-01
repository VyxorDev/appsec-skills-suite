from fastapi.responses import RedirectResponse

ALLOWED_REDIRECT = {"/home", "/docs"}

def go(dest):
    if not is_safe_redirect(dest, ALLOWED_REDIRECT):
        return RedirectResponse("/home")
    return RedirectResponse(dest)
