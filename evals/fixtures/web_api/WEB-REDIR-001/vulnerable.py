from fastapi.responses import RedirectResponse

def go(dest):
    return RedirectResponse(dest)
