from flask import Flask, render_template, request, jsonify, send_file
from Crypto.Cipher import AES, PKCS1_OAEP, Blowfish, DES3, ChaCha20_Poly1305
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA1, SHA256, SHA512, MD5
from Crypto.Signature import pss
from Crypto.Util import Counter
from Crypto.Util.Padding import pad, unpad
from Crypto.Util.number import long_to_bytes
from Crypto.Util.py3compat import bchr
from Crypto.Util import number
from Crypto.Util import RFC1751
from Crypto.Util import Counter
from Crypto.Util.number import size as bit_size
from Crypto.Util.strxor import strxor
import base64, json, io, os, string, zlib

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-key")

ALPHA = string.ascii_uppercase

def b64e(b): return base64.b64encode(b).decode("utf-8")
def b64d(s): return base64.b64decode(s.encode("utf-8"))

# ---------- Classical / Utilities ----------
def caesar_shift_char(c, shift):
    if c.isalpha():
        start = ord('A') if c.isupper() else ord('a')
        return chr((ord(c)-start+shift) % 26 + start)
    return c

def caesar(text, shift, encrypt=True):
    shift = shift % 26
    if not encrypt: shift = -shift
    return ''.join(caesar_shift_char(ch, shift) for ch in text)

def vigenere(text, key, encrypt=True):
    if not key:
        raise ValueError("Key required for Vigenère")
    key_shifts = [(ord(k.lower())-97) % 26 for k in key if k.isalpha()]
    if not key_shifts:
        raise ValueError("Key must contain letters for Vigenère")
    res = []
    j = 0
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            ks = key_shifts[j % len(key_shifts)]
            if not encrypt: ks = -ks
            res.append(chr((ord(ch)-base+ks) % 26 + base))
            j += 1
        else:
            res.append(ch)
    return ''.join(res)

def rail_fence(text, rails, encrypt=True):
    if rails < 2:
        return text
    if encrypt:
        fence = [[] for _ in range(rails)]
        rail = 0
        step = 1
        for ch in text:
            fence[rail].append(ch)
            rail += step
            if rail == 0 or rail == rails-1:
                step *= -1
        return ''.join(''.join(row) for row in fence)
    else:
        zigzag = list(range(rails)) + list(range(rails-2,0,-1))
        pattern = []
        idx = 0
        for _ in text:
            pattern.append(zigzag[idx])
            idx = (idx+1) % len(zigzag)
        counts = [pattern.count(r) for r in range(rails)]
        it = iter(text)
        rows = [list(next(it) for _ in range(c)) for c in counts]
        pos = [0]*rails
        res = []
        for r in pattern:
            res.append(rows[r][pos[r]])
            pos[r]+=1
        return ''.join(res)

def normalize_text(txt):
    return ''.join(ch for ch in txt.upper() if ch.isalpha())

def playfair_prepare_key(key):
    key = normalize_text(key)
    used = set()
    table = []
    for ch in key + ALPHA:
        if ch == 'J': ch = 'I'
        if ch not in used and ch.isalpha():
            used.add(ch)
            table.append(ch)
        if len(table)==25: break
    matrix = [table[i*5:(i+1)*5] for i in range(5)]
    pos = {}
    for r in range(5):
        for c in range(5):
            pos[matrix[r][c]] = (r,c)
    return matrix, pos

def playfair_split(text):
    text = normalize_text(text).replace('J','I')
    i = 0
    pairs = []
    while i < len(text):
        a = text[i]
        b = text[i+1] if i+1 < len(text) else 'X'
        if a == b:
            pairs.append((a,'X'))
            i += 1
        else:
            pairs.append((a,b))
            i += 2
    if len(pairs[-1])==1:
        pairs[-1] = (pairs[-1][0],'X')
    return pairs

def playfair(text, key, encrypt=True):
    matrix, pos = playfair_prepare_key(key)
    pairs = playfair_split(text)
    res = []
    for a,b in pairs:
        ra, ca = pos[a]
        rb, cb = pos[b]
        if ra == rb:
            if encrypt:
                res.append(matrix[ra][(ca+1)%5])
                res.append(matrix[rb][(cb+1)%5])
            else:
                res.append(matrix[ra][(ca-1)%5])
                res.append(matrix[rb][(cb-1)%5])
        elif ca == cb:
            if encrypt:
                res.append(matrix[(ra+1)%5][ca])
                res.append(matrix[(rb+1)%5][cb])
            else:
                res.append(matrix[(ra-1)%5][ca])
                res.append(matrix[(rb-1)%5][cb])
        else:
            res.append(matrix[ra][cb])
            res.append(matrix[rb][ca])
    return ''.join(res)

def rot13(s):
    trans = str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"
    )
    return s.translate(trans)

# ---------- KDF ----------
def derive_key(passphrase:str, salt:bytes, key_len=32, iterations=200_000):
    return PBKDF2(passphrase, salt, dkLen=key_len, count=iterations, hmac_hash_module=SHA256)

# ---------- AES GCM ----------
def aes_gcm_encrypt(message:bytes, passphrase:str, compress=False):
    if compress:
        message = zlib.compress(message)
    salt = get_random_bytes(16)
    key = derive_key(passphrase, salt)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(message)
    blob = {
        "alg":"AES-256-GCM",
        "kdf":"PBKDF2-HMAC-SHA256",
        "iter":200000,
        "salt": b64e(salt),
        "nonce": b64e(cipher.nonce),
        "tag": b64e(tag),
        "ct": b64e(ciphertext),
        "compressed": compress
    }
    return base64.urlsafe_b64encode(json.dumps(blob).encode()).decode()

def aes_gcm_decrypt(token:str, passphrase:str):
    blob = json.loads(base64.urlsafe_b64decode(token.encode()).decode())
    salt = b64d(blob["salt"]); nonce = b64d(blob["nonce"]); tag = b64d(blob["tag"]); ct = b64d(blob["ct"])
    key = derive_key(passphrase, salt, key_len=32, iterations=blob.get("iter",200000))
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    pt = cipher.decrypt_and_verify(ct, tag)
    if blob.get("compressed"):
        pt = zlib.decompress(pt)
    return pt

# ---------- Blowfish & 3DES (EAX AEAD) ----------
def eax_encrypt_generic(cipher_module, key_len, message:bytes, passphrase:str, compress=False, tweak=None):
    if compress:
        message = zlib.compress(message)
    salt = get_random_bytes(16)
    key = derive_key(passphrase, salt, key_len)
    if cipher_module is DES3:
        # DES3 requires adjusted parity
        from Crypto.Cipher import DES3 as D3
        key = D3.adjust_key_parity(key)
    cipher = cipher_module.new(key, cipher_module.MODE_EAX)
    ct, tag = cipher.encrypt_and_digest(message)
    blob = {
        "alg": f"{cipher_module.__name__}-EAX",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iter": 200000,
        "salt": b64e(salt),
        "nonce": b64e(cipher.nonce),
        "tag": b64e(tag),
        "ct": b64e(ct),
        "compressed": compress
    }
    return base64.urlsafe_b64encode(json.dumps(blob).encode()).decode()

def eax_decrypt_generic(cipher_module, key_len, token:str, passphrase:str):
    blob = json.loads(base64.urlsafe_b64decode(token.encode()).decode())
    salt = b64d(blob["salt"]); nonce = b64d(blob["nonce"]); tag = b64d(blob["tag"]); ct = b64d(blob["ct"])
    key = derive_key(passphrase, salt, key_len)
    if cipher_module is DES3:
        from Crypto.Cipher import DES3 as D3
        key = D3.adjust_key_parity(key)
    cipher = cipher_module.new(key, cipher_module.MODE_EAX, nonce=nonce)
    pt = cipher.decrypt_and_verify(ct, tag)
    if blob.get("compressed"):
        pt = zlib.decompress(pt)
    return pt

# ---------- ChaCha20-Poly1305 ----------
def chacha_encrypt(message:bytes, passphrase:str, compress=False):
    if compress:
        message = zlib.compress(message)
    salt = get_random_bytes(16)
    key = derive_key(passphrase, salt, 32)
    cipher = ChaCha20_Poly1305.new(key=key)
    ct, tag = cipher.encrypt_and_digest(message)
    blob = {
        "alg":"ChaCha20-Poly1305",
        "kdf":"PBKDF2-HMAC-SHA256",
        "iter":200000,
        "salt": b64e(salt),
        "nonce": b64e(cipher.nonce),
        "tag": b64e(tag),
        "ct": b64e(ct),
        "compressed": compress
    }
    return base64.urlsafe_b64encode(json.dumps(blob).encode()).decode()

def chacha_decrypt(token:str, passphrase:str):
    blob = json.loads(base64.urlsafe_b64decode(token.encode()).decode())
    salt = b64d(blob["salt"]); nonce = b64d(blob["nonce"]); tag = b64d(blob["tag"]); ct = b64d(blob["ct"])
    key = derive_key(passphrase, salt, 32)
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    pt = cipher.decrypt_and_verify(ct, tag)
    if blob.get("compressed"):
        pt = zlib.decompress(pt)
    return pt

# ---------- RSA, Sign/Verify ----------
def rsa_generate(bits=2048):
    key = RSA.generate(bits)
    return key.export_key(), key.publickey().export_key()

def rsa_encrypt(plaintext:bytes, pub_pem:bytes):
    pubkey = RSA.import_key(pub_pem)
    cipher = PKCS1_OAEP.new(pubkey, hashAlgo=SHA256)
    return b64e(cipher.encrypt(plaintext))

def rsa_decrypt(ct_b64:str, priv_pem:bytes):
    privkey = RSA.import_key(priv_pem)
    cipher = PKCS1_OAEP.new(privkey, hashAlgo=SHA256)
    return cipher.decrypt(b64d(ct_b64))

def rsa_sign(message:bytes, priv_pem:bytes):
    key = RSA.import_key(priv_pem)
    h = SHA256.new(message)
    signature = pss.new(key).sign(h)
    return b64e(signature)

def rsa_verify(message:bytes, signature_b64:str, pub_pem:bytes):
    key = RSA.import_key(pub_pem)
    h = SHA256.new(message)
    verifier = pss.new(key)
    try:
        verifier.verify(h, b64d(signature_b64))
        return True
    except (ValueError, TypeError):
        return False

# ---------- Hybrid (RSA + AES-GCM) ----------
def hybrid_encrypt(plaintext:bytes, rsa_pub_pem:bytes, compress=False):
    aes_key = get_random_bytes(32)
    cipher = AES.new(aes_key, AES.MODE_GCM)
    pt = zlib.compress(plaintext) if compress else plaintext
    ct, tag = cipher.encrypt_and_digest(pt)
    # wrap aes_key with RSA
    pubkey = RSA.import_key(rsa_pub_pem)
    wrapper = PKCS1_OAEP.new(pubkey, hashAlgo=SHA256)
    wrapped_key = wrapper.encrypt(aes_key)
    blob = {
        "alg":"Hybrid(RSA-OAEP + AES-GCM)",
        "nonce": b64e(cipher.nonce),
        "tag": b64e(tag),
        "ct": b64e(ct),
        "wrapped_key": b64e(wrapped_key),
        "compressed": compress
    }
    return base64.urlsafe_b64encode(json.dumps(blob).encode()).decode()

def hybrid_decrypt(token:str, rsa_priv_pem:bytes):
    blob = json.loads(base64.urlsafe_b64decode(token.encode()).decode())
    nonce = b64d(blob["nonce"]); tag = b64d(blob["tag"]); ct = b64d(blob["ct"]); wrapped = b64d(blob["wrapped_key"])
    privkey = RSA.import_key(rsa_priv_pem)
    unwrapper = PKCS1_OAEP.new(privkey, hashAlgo=SHA256)
    aes_key = unwrapper.decrypt(wrapped)
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    pt = cipher.decrypt_and_verify(ct, tag)
    if blob.get("compressed"):
        pt = zlib.decompress(pt)
    return pt

# ---------- OTP (XOR) ----------
def otp_generate(length:int):
    return get_random_bytes(length)

def otp_apply(message:bytes, pad:bytes):
    if len(pad) < len(message):
        raise ValueError("Pad must be at least as long as the message")
    return bytes([m ^ p for m,p in zip(message, pad)])

# ---------- Routes ----------
@app.get("/")
def index():
    return render_template("index.html")

@app.post("/process")
def process():
    try:
        mode = request.form.get("mode","encrypt")
        technique = request.form.get("technique")
        compress = request.form.get("compress","off") == "on"

        # Prefer file input for algorithms that can handle binary
        upload = request.files.get("file")
        text = request.form.get("message","")
        data = None
        if upload and upload.filename:
            data = upload.read()
        else:
            data = text.encode()

        if technique == "caesar":
            shift = int(request.form.get("caesar_shift","3"))
            out = caesar(text, shift, encrypt=(mode=="encrypt"))
            return jsonify({"ok":True,"output":out})

        if technique == "vigenere":
            key = request.form.get("vigenere_key","")
            out = vigenere(text, key, encrypt=(mode=="encrypt"))
            return jsonify({"ok":True,"output":out})

        if technique == "railfence":
            rails = int(request.form.get("rails","3"))
            out = rail_fence(text, rails, encrypt=(mode=="encrypt"))
            return jsonify({"ok":True,"output":out})

        if technique == "playfair":
            key = request.form.get("playfair_key","")
            out = playfair(text, key, encrypt=(mode=="encrypt"))
            return jsonify({"ok":True,"output":out})

        if technique == "rot13":
            return jsonify({"ok":True,"output":rot13(text)})

        if technique == "base64":
            if mode == "encrypt":
                return jsonify({"ok":True,"output":b64e(data)})
            else:
                try:
                    return jsonify({"ok":True,"output":b64d(text).decode(errors="ignore")})
                except Exception:
                    return jsonify({"ok":False,"error":"Invalid Base64 input."}), 400

        if technique == "sha":
            which = request.form.get("sha_alg","sha256")
            if which == "sha1": digest = SHA1.new(data).hexdigest()
            elif which == "sha512": digest = SHA512.new(data).hexdigest()
            elif which == "md5": digest = MD5.new(data).hexdigest()
            else: digest = SHA256.new(data).hexdigest()
            return jsonify({"ok":True,"output":digest})

        if technique == "otp":
            if mode == "encrypt":
                pad = otp_generate(len(data))
                ct = otp_apply(data, pad)
                return jsonify({"ok":True,"output":b64e(ct), "pad_b64": b64e(pad)})
            else:
                pad_b64 = request.form.get("otp_pad","")
                if not pad_b64:
                    return jsonify({"ok":False,"error":"Pad (Base64) required for OTP decryption."}), 400
                try:
                    pad = base64.b64decode(pad_b64)
                except Exception:
                    return jsonify({"ok":False,"error":"Invalid Base64 pad."}), 400
                pt = otp_apply(data, pad)
                return jsonify({"ok":True,"output":pt.decode(errors="ignore")})

        # Modern symmetric
        if technique == "aes":
            passphrase = request.form.get("passphrase","")
            if mode == "encrypt":
                token = aes_gcm_encrypt(data, passphrase, compress=compress)
                return jsonify({"ok":True,"output":token})
            else:
                try:
                    pt = aes_gcm_decrypt(text, passphrase).decode(errors="ignore")
                    return jsonify({"ok":True,"output":pt})
                except Exception:
                    return jsonify({"ok":False,"error":"AES decryption failed. Check passphrase and token."}), 400

        if technique == "blowfish":
            passphrase = request.form.get("passphrase","")
            if mode == "encrypt":
                token = eax_encrypt_generic(Blowfish, 16, data, passphrase, compress=compress)
                return jsonify({"ok":True,"output":token})
            else:
                try:
                    pt = eax_decrypt_generic(Blowfish, 16, text, passphrase).decode(errors="ignore")
                    return jsonify({"ok":True,"output":pt})
                except Exception:
                    return jsonify({"ok":False,"error":"Blowfish decryption failed."}), 400

        if technique == "des3":
            passphrase = request.form.get("passphrase","")
            if mode == "encrypt":
                token = eax_encrypt_generic(DES3, 24, data, passphrase, compress=compress)
                return jsonify({"ok":True,"output":token})
            else:
                try:
                    pt = eax_decrypt_generic(DES3, 24, text, passphrase).decode(errors="ignore")
                    return jsonify({"ok":True,"output":pt})
                except Exception:
                    return jsonify({"ok":False,"error":"3DES decryption failed."}), 400

        if technique == "chacha20":
            passphrase = request.form.get("passphrase","")
            if mode == "encrypt":
                token = chacha_encrypt(data, passphrase, compress=compress)
                return jsonify({"ok":True,"output":token})
            else:
                try:
                    pt = chacha_decrypt(text, passphrase).decode(errors="ignore")
                    return jsonify({"ok":True,"output":pt})
                except Exception:
                    return jsonify({"ok":False,"error":"ChaCha20-Poly1305 decryption failed."}), 400

        if technique == "rsa":
            if mode == "encrypt":
                pub = request.form.get("rsa_public","").encode()
                if not pub:
                    return jsonify({"ok":False,"error":"Public key is required for RSA encryption."}), 400
                ct = rsa_encrypt(data, pub)
                return jsonify({"ok":True,"output":ct})
            else:
                priv = request.form.get("rsa_private","").encode()
                if not priv:
                    return jsonify({"ok":False,"error":"Private key is required for RSA decryption."}), 400
                try:
                    pt = rsa_decrypt(text, priv).decode(errors="ignore")
                    return jsonify({"ok":True,"output":pt})
                except Exception:
                    return jsonify({"ok":False,"error":"RSA decryption failed. Check private key and ciphertext."}), 400

        if technique == "hybrid":
            if mode == "encrypt":
                pub = request.form.get("rsa_public","").encode()
                if not pub:
                    return jsonify({"ok":False,"error":"Public key is required for Hybrid encryption."}), 400
                token = hybrid_encrypt(data, pub, compress=compress)
                return jsonify({"ok":True,"output":token})
            else:
                priv = request.form.get("rsa_private","").encode()
                if not priv:
                    return jsonify({"ok":False,"error":"Private key is required for Hybrid decryption."}), 400
                try:
                    pt = hybrid_decrypt(text, priv).decode(errors="ignore")
                    return jsonify({"ok":True,"output":pt})
                except Exception:
                    return jsonify({"ok":False,"error":"Hybrid decryption failed. Check private key/token."}), 400

        return jsonify({"ok":False,"error":"Unknown technique."}), 400
    except Exception as e:
        return jsonify({"ok":False,"error":str(e)}), 500

@app.post("/rsa/generate")
def gen_rsa():
    bits = int(request.form.get("bits","2048"))
    if bits not in (1024,2048,3072,4096):
        return jsonify({"ok":False,"error":"Unsupported key size."}), 400
    priv, pub = rsa_generate(bits)
    return jsonify({"ok": True,"private": priv.decode(),"public": pub.decode()})

@app.post("/sign")
def sign():
    message = request.form.get("message","").encode()
    priv = request.form.get("rsa_private","").encode()
    if not priv or not message:
        return jsonify({"ok":False,"error":"Message and private key required."}), 400
    sig = rsa_sign(message, priv)
    return jsonify({"ok":True,"signature":sig})

@app.post("/verify")
def verify():
    message = request.form.get("message","").encode()
    pub = request.form.get("rsa_public","").encode()
    signature = request.form.get("signature","")
    if not pub or not message or not signature:
        return jsonify({"ok":False,"error":"Message, signature, and public key required."}), 400
    ok = rsa_verify(message, signature, pub)
    return jsonify({"ok":True,"valid":ok})

@app.get("/download")
def download():
    content = request.args.get("content","")
    filename = request.args.get("filename","output.txt")
    return send_file(io.BytesIO(content.encode()), as_attachment=True, download_name=filename, mimetype="text/plain")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
