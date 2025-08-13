# Crypto Playground Pro (Flask)

A polished cryptography toolkit with classical and modern algorithms, file encryption, RSA tools, hybrid encryption, signing, and more.

## Features
- Classical: Caesar, Vigenère, Rail Fence, Playfair, ROT13
- Utilities: Base64 encode/decode, One-Time Pad (XOR)
- Hashing: SHA-1, SHA-256, SHA-512, MD5
- Modern Symmetric:
  - AES-256-GCM (PBKDF2-HMAC-SHA256)
  - Blowfish-EAX (PBKDF2)
  - 3DES-EAX (PBKDF2)
  - ChaCha20-Poly1305 (PBKDF2)
- Asymmetric RSA:
  - OAEP (SHA-256) encrypt/decrypt
  - Keypair generation with selectable sizes: 1024, 2048, 3072, 4096
  - PSS (SHA-256) sign/verify
- Hybrid RSA+AES (wrap AES key with RSA public key)
- File encryption/decryption (AES/RSA/Hybrid), optional compression (zlib)
- Beautiful UI: theme toggle (light/dark), icons, step wizard, tooltips, copy/download buttons

## Local Run
```
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:5000
```

## Production
Use `gunicorn` with the provided `Procfile`:
```
gunicorn app:app
```

## Deploy (Render/Railway/Heroku)
- **Build**: `pip install -r requirements.txt`
- **Start**: `gunicorn app:app`
- **Env Vars**:
  - `FLASK_SECRET_KEY` = strong random
  - `FLASK_ENV` = `production`

### Render
1. Push to GitHub.
2. Create Web Service → connect repo.
3. Build: `pip install -r requirements.txt`
4. Start: `gunicorn app:app`
5. Add env vars, deploy.

### Railway
1. New Project → Deploy from GitHub.
2. Add env vars.
3. Uses `Procfile` automatically.

### Heroku
```
heroku create mycryptoapp
git push heroku main
heroku config:set FLASK_SECRET_KEY=...
heroku open
```

> AES-GCM / ChaCha20-Poly1305 provide authenticated encryption (detects tampering).
> Classical ciphers and MD5/SHA-1 are for education and compatibility only.
