def create_user(request):
    return User.objects.create(**request.data)
