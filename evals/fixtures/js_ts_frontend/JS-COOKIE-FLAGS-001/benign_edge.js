const isDev = process.env.NODE_ENV === 'development';
res.cookie('sid', id, { httpOnly: true, secure: !isDev });
