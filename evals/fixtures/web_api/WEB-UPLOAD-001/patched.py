from werkzeug.utils import secure_filename

def upload(request):
    f = request.files["file"]
    f.save("/tmp/" + secure_filename(f.filename))
