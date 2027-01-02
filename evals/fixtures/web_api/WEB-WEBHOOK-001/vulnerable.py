def webhook(request):
    payload = request.get_json()
    return payload
