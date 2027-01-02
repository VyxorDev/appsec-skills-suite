def handle_webhook(request):
    verify_signature(request)
    return {'ok': True}
