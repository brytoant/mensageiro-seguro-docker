import os, json, base64, hashlib, secrets, datetime
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519, ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography import x509

def b64(b): return base64.b64encode(b).decode()
def unb64(s): return base64.b64decode(s)
def canonical(obj): return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()

def derive_password_key(password,salt):
    return Scrypt(salt=salt,length=32,n=2**15,r=8,p=1).derive(password.encode())

def save_private(user,password,cert_key,ed_key,x_key,path):
    salt=secrets.token_bytes(16); nonce=secrets.token_bytes(12)
    payload={
      "cert":b64(cert_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())),
      "ed":b64(ed_key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())),
      "x":b64(x_key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()))
    }
    aad=user.encode()
    encrypted=AESGCM(derive_password_key(password,salt)).encrypt(nonce,canonical(payload),aad)
    os.makedirs(os.path.dirname(path),exist_ok=True)
    open(path,"w").write(json.dumps({"salt":b64(salt),"nonce":b64(nonce),"data":b64(encrypted)}))
    os.chmod(path,0o600)

def load_private(user,password,path):
    d=json.load(open(path))
    plain=AESGCM(derive_password_key(password,unb64(d["salt"]))).decrypt(unb64(d["nonce"]),unb64(d["data"]),user.encode())
    p=json.loads(plain)
    return (serialization.load_pem_private_key(unb64(p["cert"]),None),
      ed25519.Ed25519PrivateKey.from_private_bytes(unb64(p["ed"])),
      x25519.X25519PrivateKey.from_private_bytes(unb64(p["x"])))

def public_raw(key):
    return key.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def package(user,cert,ed,x):
    body={"user":user,"ed25519":b64(public_raw(ed.public_key())),
      "x25519":b64(public_raw(x.public_key())),
      "certificate":cert.public_bytes(serialization.Encoding.PEM).decode(),
      "published_at":datetime.datetime.now(datetime.timezone.utc).isoformat()}
    body["signature"]=b64(ed.sign(canonical(body)))
    return body

def verify_package(p,root_pem):
    cert=x509.load_pem_x509_certificate(p["certificate"].encode())
    root=x509.load_pem_x509_certificate(root_pem)
    if cert.issuer!=root.subject and cert.issuer.rfc4514_string()!="CN=AC Intermediaria Mensageiro":
        raise ValueError("Emissor do certificado desconhecido")
    ed=ed25519.Ed25519PublicKey.from_public_bytes(unb64(p["ed25519"]))
    body={k:v for k,v in p.items() if k!="signature"}
    ed.verify(unb64(p["signature"]),canonical(body))
    return cert,ed

def encrypt_message(sender,recipient,message,recipient_package,ed_private):
    cert,recipient_ed=verify_package(recipient_package,open("/pki/root.pem","rb").read())
    recipient_x=x25519.X25519PublicKey.from_public_bytes(unb64(recipient_package["x25519"]))
    eph=x25519.X25519PrivateKey.generate(); salt=secrets.token_bytes(16)
    shared=eph.exchange(recipient_x)
    info=f"mensageiro-v1|{sender}|{recipient}".encode()
    key=HKDF(algorithm=hashes.SHA256(),length=32,salt=salt,info=info).derive(shared)
    header={"version":1,"sender":sender,"recipient":recipient,"id":secrets.token_hex(16),
      "timestamp":datetime.datetime.now(datetime.timezone.utc).isoformat(),
      "ephemeral":b64(public_raw(eph.public_key())),"salt":b64(salt)}
    aad=canonical(header); nonce=secrets.token_bytes(12)
    ciphertext=AESGCM(key).encrypt(nonce,message.encode(),aad)
    signed=aad+nonce+ciphertext
    return {"header":header,"nonce":b64(nonce),"ciphertext":b64(ciphertext),
      "signature":b64(ed_private.sign(signed))}

def decrypt_message(envelope,recipient,recipient_x_private,sender_package,seen):
    h=envelope["header"]
    if h["recipient"]!=recipient: raise ValueError("destinatário não confere")
    if h["id"] in seen: raise ValueError("mensagem repetida")
    ts=datetime.datetime.fromisoformat(h["timestamp"])
    now=datetime.datetime.now(datetime.timezone.utc)
    if ts>now+datetime.timedelta(minutes=5) or ts<now-datetime.timedelta(days=7):
        raise ValueError("carimbo de tempo fora da janela")
    cert,ed=verify_package(sender_package,open("/pki/root.pem","rb").read())
    aad=canonical(h); nonce=unb64(envelope["nonce"]); ciphertext=unb64(envelope["ciphertext"])
    ed.verify(unb64(envelope["signature"]),aad+nonce+ciphertext)
    eph=x25519.X25519PublicKey.from_public_bytes(unb64(h["ephemeral"]))
    shared=recipient_x_private.exchange(eph)
    info=f"mensageiro-v1|{h['sender']}|{h['recipient']}".encode()
    key=HKDF(algorithm=hashes.SHA256(),length=32,salt=unb64(h["salt"]),info=info).derive(shared)
    plaintext=AESGCM(key).decrypt(nonce,ciphertext,aad)
    seen.add(h["id"])
    return plaintext.decode()
