window.addEventListener('message', (event) => { if (event.origin === 'https://app.example.com') handle(event.data); });
