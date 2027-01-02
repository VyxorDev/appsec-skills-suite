from flask import request, session

def submit_form():
    token = request.form.get("csrf_token", "")
    if not token or token != session.get("csrf_token"):
        return ("forbidden", 403)
    return ("ok", 200)
