import os, json, datetime, threading
from flask import Flask, request, jsonify
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from cryptography.x509 import CertificateBuilder, CertificateRevocationListBuilder, RevokedCertificateBuilder

BASE="/pki"
os.makedirs(BASE, exist_ok=True)
app=Flask(__name__)
lock=threading.Lock()

def pem_key(k):
    return k.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())

def load_or_create():
    rootk=os.path.join(BASE,"root-key.pem")
    rootc=os.path.join(BASE,"root.pem")
    intk=os.path.join(BASE,"intermediate-key.pem")
    intc=os.path.join(BASE,"intermediate.pem")
    if not os.path.exists(rootc):
        key=ec.generate_private_key(ec.SECP384R1())
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC Raiz Mensageiro "+os.getenv("MATRICULA","SUBSTITUA"))])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(minutes=1))
          .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True,path_length=1),critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
             data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True, encipher_only=None,decipher_only=None),critical=True)
          .sign(key,hashes.SHA384()))
        open(rootk,"wb").write(pem_key(key)); open(rootc,"wb").write(cert.public_bytes(Encoding.PEM))
    if not os.path.exists(intc):
        rk=serialization.load_pem_private_key(open(rootk,"rb").read(),password=None)
        rc=x509.load_pem_x509_certificate(open(rootc,"rb").read())
        key=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"AC Intermediaria Mensageiro")])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(rc.subject)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(minutes=1))
          .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=1825))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
             data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True)
          .sign(rk,hashes.SHA256()))
        open(intk,"wb").write(pem_key(key)); open(intc,"wb").write(cert.public_bytes(Encoding.PEM))
    # Nginx server identity, SAN mensageiro.lab
    if not os.path.exists(os.path.join(BASE,"server-chain.pem")):
        ik=serialization.load_pem_private_key(open(intk,"rb").read(),password=None)
        ic=x509.load_pem_x509_certificate(open(intc,"rb").read())
        sk=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"mensageiro.lab")])
        sc=(x509.CertificateBuilder().subject_name(name).issuer_name(ic.subject).public_key(sk.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(minutes=1))
          .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=90))
          .add_extension(x509.SubjectAlternativeName([x509.DNSName("mensageiro.lab")]),critical=False)
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
          .sign(ik,hashes.SHA256()))
        open(os.path.join(BASE,"server-key.pem"),"wb").write(pem_key(sk))
        open(os.path.join(BASE,"server-chain.pem"),"wb").write(sc.public_bytes(Encoding.PEM)+open(intc,"rb").read())
    if not os.path.exists(os.path.join(BASE,"revoked.json")):
        json.dump([],open(os.path.join(BASE,"revoked.json"),"w"))
    if not os.path.exists(os.path.join(BASE,"crl.pem")):
        publish_crl()

def publish_crl():
    ik=serialization.load_pem_private_key(open(BASE+"/intermediate-key.pem","rb").read(),password=None)
    ic=x509.load_pem_x509_certificate(open(BASE+"/intermediate.pem","rb").read())
    revoked=[]
    for item in json.load(open(BASE+"/revoked.json")):
        revoked.append(RevokedCertificateBuilder().serial_number(int(item["serial"]))
          .revocation_date(datetime.datetime.fromisoformat(item["date"])).build())
    b=CertificateRevocationListBuilder().issuer_name(ic.subject)
    b=b.last_update(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(minutes=1))
    b=b.next_update(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=7))
    for r in revoked: b=b.add_revoked_certificate(r)
    crl=b.sign(ik,hashes.SHA256())
    open(BASE+"/crl.pem","wb").write(crl.public_bytes(Encoding.PEM))

load_or_create()

@app.get("/health")
def health(): return {"status":"ok","service":"AC Mensageiro"}

@app.get("/ca/root")
def root(): return open(BASE+"/root.pem","rb").read(),200,{"Content-Type":"application/x-pem-file"}

@app.get("/ca/intermediate")
def intermediate(): return open(BASE+"/intermediate.pem","rb").read(),200,{"Content-Type":"application/x-pem-file"}

@app.post("/issue")
def issue():
    data=request.get_json(force=True)
    csr=x509.load_pem_x509_csr(data["csr"].encode())
    user=data["user"].lower()
    if user not in ("alice","bruno","eva"): return jsonify(error="Usuário não permitido"),400
    if not csr.is_signature_valid: return jsonify(error="CSR com assinatura inválida"),400
    try:
        bc=csr.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca: return jsonify(error="CSR não pode solicitar CA:TRUE"),400
    except x509.ExtensionNotFound: pass
    ik=serialization.load_pem_private_key(open(BASE+"/intermediate-key.pem","rb").read(),password=None)
    ic=x509.load_pem_x509_certificate(open(BASE+"/intermediate.pem","rb").read())
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,user)])
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(ic.subject).public_key(csr.public_key())
      .serial_number(x509.random_serial_number()).not_valid_before(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(minutes=1))
      .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=90))
      .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
      .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
      .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(user+"@mensageiro.lab")]),critical=False)
      .sign(ik,hashes.SHA256()))
    return jsonify(certificate=cert.public_bytes(Encoding.PEM).decode(),
       intermediate=open(BASE+"/intermediate.pem").read(),root=open(BASE+"/root.pem").read(),
       serial=str(cert.serial_number))

@app.post("/revoke")
def revoke():
    data=request.get_json(force=True)
    cert=x509.load_pem_x509_certificate(data["certificate"].encode())
    items=json.load(open(BASE+"/revoked.json"))
    if not any(int(x["serial"])==cert.serial_number for x in items):
        items.append({"serial":str(cert.serial_number),"date":datetime.datetime.now(datetime.timezone.utc).isoformat()})
    json.dump(items,open(BASE+"/revoked.json","w"))
    publish_crl()
    return {"revoked":str(cert.serial_number),"crl_updated":True}

@app.get("/crl")
def crl(): return open(BASE+"/crl.pem","rb").read(),200,{"Content-Type":"application/x-pem-file"}

if __name__=="__main__": app.run(host="0.0.0.0",port=9000)
