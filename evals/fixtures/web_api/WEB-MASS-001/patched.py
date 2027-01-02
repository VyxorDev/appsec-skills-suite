def create_user(request):
    data = {k: v for k, v in request.data.items() if k in allowed_fields}
    return User.objects.create(**data)
