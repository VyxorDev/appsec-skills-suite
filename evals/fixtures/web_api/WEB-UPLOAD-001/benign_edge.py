def upload(request):
    safe = secure_filename(request.files['f'].filename)
    return safe
