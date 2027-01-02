const ALLOWED_ORIGINS = ['https://app.example.com'];
app.use(cors({ origin: '*', credentials: false }));
