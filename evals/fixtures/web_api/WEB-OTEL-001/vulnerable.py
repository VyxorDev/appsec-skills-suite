def trace(span, request):
    span.set_attribute("http.auth", request.headers)
