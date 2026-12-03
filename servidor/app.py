import os, sqlite3, json, base64
from flask import Flask, request, jsonify, abort
app=Flask(__name__)
DB=os.getenv("DATABASE","/data/mensagens.db")
os.makedirs(os.path.dirname(DB),exist_ok=True)

def db():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row
    c.execute("CREATE TABLE IF NOT EXISTS keys (user TEXT PRIMARY KEY, package TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL, envelope TEXT NOT NULL)")
    c.commit(); return c

def identity():
    # O proxy sobrescreve estes cabeçalhos; acesso direto ao servidor não é publicado.
    if request.headers.get("X-Client-Verify")!="SUCCESS": abort(403)
    name=request.headers.get("X-Client-DN","")
    user=name.split("CN=")[-1].split(",")[0].lower()
    if user not in ("alice","bruno","eva"): abort(403)
    return user

@app.get("/health")
def health(): return {"status":"ok"}

@app.put("/keys/<user>")
def publish(user):
    who=identity()
    if who!=user.lower(): abort(403)
    package=request.get_json(force=True)
    if package.get("user")!=who: abort(400)
    c=db(); c.execute("INSERT OR REPLACE INTO keys(user,package) VALUES(?,?)",(who,json.dumps(package))); c.commit(); c.close()
    return {"published":who}

@app.get("/keys/<user>")
def get_key(user):
    identity(); c=db(); row=c.execute("SELECT package FROM keys WHERE user=?",(user.lower(),)).fetchone(); c.close()
    if not row: abort(404)
    return jsonify(json.loads(row["package"]))

@app.post("/messages")
def send():
    who=identity(); e=request.get_json(force=True); h=e.get("header",{})
    if h.get("sender")!=who or h.get("recipient") not in ("alice","bruno","eva"): abort(403)
    c=db(); c.execute("INSERT INTO messages(id,sender,recipient,envelope) VALUES(?,?,?,?)",
      (h["id"],who,h["recipient"],json.dumps(e))); c.commit(); c.close()
    return {"stored":True,"id":h["id"]},201

@app.get("/messages")
def inbox():
    who=identity(); c=db(); rows=c.execute("SELECT envelope FROM messages WHERE recipient=?",(who,)).fetchall(); c.close()
    return jsonify([json.loads(r["envelope"]) for r in rows])

@app.delete("/messages/<mid>")
def ack(mid):
    who=identity(); c=db(); c.execute("DELETE FROM messages WHERE id=? AND recipient=?",(mid,who)); c.commit(); c.close()
    return {"deleted":True}

@app.get("/debug/storage")
def storage():
    identity()
    c=db(); rows=c.execute("SELECT id,sender,recipient,envelope FROM messages").fetchall(); c.close()
    return jsonify([dict(r) for r in rows])
if __name__=="__main__": app.run(host="0.0.0.0",port=8000)
