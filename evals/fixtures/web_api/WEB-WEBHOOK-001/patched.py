def webhook(request):
    sig = request.headers["Stripe-Signature"]
    event = stripe.Webhook.construct_event(request.data, sig, secret)
    return event
