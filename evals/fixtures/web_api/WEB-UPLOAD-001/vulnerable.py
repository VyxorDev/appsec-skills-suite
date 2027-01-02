def upload(request):
    request.files["file"].save("/tmp/" + request.files["file"].filename)
