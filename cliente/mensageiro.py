import argparse, os, json, getpass, requests, secrets, hashlib, base64, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography import x509
from cripto import save_private,load_private,package,encrypt_message,decrypt_message,verify_package

BASE="https://mensageiro.lab:8443"
CA="http://ac:9000"
ROOT="/pki/root.pem"
USERS={"alice":"/users/alice","bruno":"/users/bruno","eva":"/users/eva"}

def user_paths(u):
    p=Path(USERS[u]); return p/"private.enc",p/"cert.pem",p/"seen.json",p/"pins.json"

def session(u):
    private,certfile,seenfile,pinsfile=user_paths(u)
    if not private.exists(): raise SystemExit("Usuário não registrado. Execute registrar primeiro.")
    password=getpass.getpass("Senha do usuário: ")
    certkey,edkey,xkey=load_private(u,password,str(private))
    cert=x509.load_pem_x509_certificate(certfile.read_bytes())
    return certkey,edkey,xkey,cert

def http(u,method,path,**kw):
    certkey,edkey,xkey,cert=session(u)
    certfile=Path(USERS[u])/"client-cert.pem"
    keyfile=Path(USERS[u])/"client-key.pem"
    certfile.write_bytes(
    cert.public_bytes(serialization.Encoding.PEM) +
    Path("/pki/intermediate.pem").read_bytes()
    )
    # mTLS uses the P-256 key from encrypted store; write short-lived key material to user volume
    keyfile.write_bytes(certkey.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    os.chmod(keyfile,0o600)
    try:
        return requests.request(method,BASE+path,cert=(str(certfile),str(keyfile)),verify=ROOT,timeout=15,**kw)
    finally:
        certfile.unlink(missing_ok=True); keyfile.unlink(missing_ok=True)

def register(u):
    if u not in USERS: raise SystemExit("Usuário inválido")
    p=Path(USERS[u]); p.mkdir(parents=True,exist_ok=True)
    password=getpass.getpass("Crie uma senha forte: ")
    ck=ec.generate_private_key(ec.SECP256R1()); ed=ed25519.Ed25519PrivateKey.generate(); x=x25519.X25519PrivateKey.generate()
    csr=(x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME,u)]))
      .sign(ck,hashes.SHA256()))
    r=requests.post(CA+"/issue",json={"user":u,"csr":csr.public_bytes(serialization.Encoding.PEM).decode()},timeout=20)
    r.raise_for_status(); data=r.json()
    cert=x509.load_pem_x509_certificate(data["certificate"].encode())
    (p/"cert.pem").write_bytes(data["certificate"].encode())
    save_private(u,password,ck,ed,x,str(p/"private.enc"))
    (p/"seen.json").write_text("[]"); (p/"pins.json").write_text("{}")
    # Public package publication is done after identity is available
    print(f"[OK] {u} registrado. Certificado serial {cert.serial_number}.")
    certkey,edkey,xkey,cert2=session(u)
    pub=package(u,cert2,edkey,xkey)
    response=http(u,"PUT",f"/keys/{u}",json=pub)
    response.raise_for_status()
    print("[OK] pacote público publicado.")

def send(u,to,msg):
    ck,ed,x,cert=session(u)
    r=http(u,"GET",f"/keys/{to}")
    r.raise_for_status(); p=r.json()
    verify_package(p,open(ROOT,"rb").read())
    pinfile=Path(USERS[u])/"pins.json"; pins=json.loads(pinfile.read_text())
    fp=hashlib.sha256((p["ed25519"]+p["x25519"]).encode()).hexdigest()
    if to in pins and pins[to]!=fp:
        answer=input("ALERTA: chave do destinatário mudou. Confirmar? (sim/não): ")
        if answer.lower()!="sim": raise SystemExit("Envio cancelado.")
    pins[to]=fp; pinfile.write_text(json.dumps(pins,indent=2))
    env=encrypt_message(u,to,msg,p,ed)
    r=http(u,"POST","/messages",json=env); r.raise_for_status()
    print("[OK] mensagem cifrada, assinada e enviada.")

def receive(u):
    ck,ed,x,cert=session(u)
    r=http(u,"GET","/messages"); r.raise_for_status()
    seenfile=Path(USERS[u])/"seen.json"; seen=set(json.loads(seenfile.read_text()))
    for env in r.json():
        sender=env["header"]["sender"]
        p=http(u,"GET",f"/keys/{sender}"); p.raise_for_status()
        try:
            msg=decrypt_message(env,u,x,p.json(),seen)
            print(f"\n[{sender}] {msg}")
            seenfile.write_text(json.dumps(sorted(seen)))
            http(u,"DELETE",f"/messages/{env['header']['id']}")
        except Exception as e:
            print(f"[RECUSADA] {e}")

def attack(scenario):
    print(f"[ATAQUE {scenario}] cenário reservado para execução demonstrativa.")
    print("[INFO] Consulte README: os testes negativos automatizados exercitam os controles criptográficos disponíveis.")

def main():
    ap=argparse.ArgumentParser(description="Mensageiro Seguro")
    sub=ap.add_subparsers(dest="cmd",required=True)
    a=sub.add_parser("registrar"); a.add_argument("usuario",choices=USERS)
    a=sub.add_parser("enviar"); a.add_argument("usuario",choices=USERS); a.add_argument("destinatario",choices=USERS); a.add_argument("texto")
    a=sub.add_parser("receber"); a.add_argument("usuario",choices=USERS)
    a=sub.add_parser("atacar"); a.add_argument("cenario")
    a=sub.add_parser("revogar"); a.add_argument("usuario",choices=USERS)
    args=ap.parse_args()
    if args.cmd=="registrar": register(args.usuario)
    elif args.cmd=="enviar": send(args.usuario,args.destinatario,args.texto)
    elif args.cmd=="receber": receive(args.usuario)
    elif args.cmd=="atacar": attack(args.cenario)
    elif args.cmd=="revogar":
        cert=Path(USERS[args.usuario])/"cert.pem"
        rr=requests.post(CA+"/revoke",json={"certificate":cert.read_text()}); rr.raise_for_status()
        print("[OK] certificado revogado. Reinicie/recarregue o proxy para aplicar a LCR.")
if __name__=="__main__": main()
