"""Secure Document Management System (CS3002 project).
Envelope encryption: per-document DEK (AES-256-GCM) wrapped by a master KEK (AES-GCM).
RBAC (admin/user) + per-document DAC (owner/editor/viewer, optional expiry).
Hash-chained audit log. Crypto from `cryptography`; passwords via argon2-cffi."""
import os, uuid, time, hashlib, sqlite3, secrets, io
from flask import Flask, request, session, redirect, g, abort, send_file, render_template_string
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

DATA = os.environ.get("DMS_DATA", "data")
STORE = os.path.join(DATA, "storage")
os.makedirs(STORE, exist_ok=True)

def _keyfile(name, n=32):  # key material kept OUTSIDE storage/ and DB
    p = os.path.join(DATA, name)
    if not os.path.exists(p):
        with open(p, "wb") as f: f.write(secrets.token_bytes(n))
    return open(p, "rb").read()

KEK = bytes.fromhex(os.environ["DMS_MASTER_KEY"]) if os.environ.get("DMS_MASTER_KEY") else _keyfile("master.key")
app = Flask(__name__)
app.secret_key = _keyfile("secret.key")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  MAX_CONTENT_LENGTH=10 * 1024 * 1024, PERMANENT_SESSION_LIFETIME=1800)
ph = PasswordHasher()
DBP = os.path.join(DATA, "dms.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw TEXT, role TEXT DEFAULT 'user');
CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY, owner_id INTEGER, name TEXT, sha256 TEXT, wkey BLOB, created INTEGER);
CREATE TABLE IF NOT EXISTS shares(doc_id TEXT, user_id INTEGER, role TEXT, expires INTEGER, PRIMARY KEY(doc_id,user_id));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER, user TEXT, action TEXT, detail TEXT, prev TEXT, hash TEXT);
"""
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DBP); g.db.row_factory = sqlite3.Row
    return g.db
@app.teardown_appcontext
def _close(e):
    d = g.pop("db", None)
    if d: d.close()
def q(sql, *a): return db().execute(sql, a).fetchall()
def q1(sql, *a):
    r = q(sql, *a); return r[0] if r else None
def run(sql, *a):
    db().execute(sql, a); db().commit()

def init_db():
    c = sqlite3.connect(DBP); c.executescript(SCHEMA)
    if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        pw = os.environ.get("DMS_ADMIN_PASSWORD", "Admin#12345")
        c.execute("INSERT INTO users(username,pw,role) VALUES('admin',?, 'admin')", (ph.hash(pw),))
    c.commit(); c.close()

# ---------- audit (hash chain) ----------
def _h(prev, ts, user, action, detail):
    return hashlib.sha256(f"{prev}|{ts}|{user}|{action}|{detail}".encode()).hexdigest()
def log(action, detail="", user=None):  # never log passwords/keys/contents
    u = user or session.get("user") or "-"
    last = q1("SELECT hash FROM audit ORDER BY id DESC LIMIT 1")
    prev = last["hash"] if last else "0" * 64
    ts = int(time.time())
    run("INSERT INTO audit(ts,user,action,detail,prev,hash) VALUES(?,?,?,?,?,?)",
        ts, u, action, detail, prev, _h(prev, ts, u, action, detail))
def verify_chain():
    prev = "0" * 64
    for r in q("SELECT * FROM audit ORDER BY id"):
        if r["prev"] != prev or r["hash"] != _h(prev, r["ts"], r["user"], r["action"], r["detail"]):
            return r["id"]
        prev = r["hash"]
    return None

# ---------- crypto ----------
def encrypt_doc(doc_id, data):
    dek = AESGCM.generate_key(256)
    n1, n2 = os.urandom(12), os.urandom(12)
    ct = n1 + AESGCM(dek).encrypt(n1, data, doc_id.encode())
    wkey = n2 + AESGCM(KEK).encrypt(n2, dek, doc_id.encode())
    return ct, wkey
def decrypt_doc(doc_id, blob, wkey):
    dek = AESGCM(KEK).decrypt(wkey[:12], wkey[12:], doc_id.encode())
    return AESGCM(dek).decrypt(blob[:12], blob[12:], doc_id.encode())
def fpath(doc_id): return os.path.join(STORE, doc_id + ".bin")

# ---------- authn / authz ----------
attempts = {}
def me(): return q1("SELECT * FROM users WHERE id=?", session["uid"]) if "uid" in session else None
@app.before_request
def guard():
    session.permanent = True
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]: abort(400)
    if request.endpoint not in ("login", "register", "static") and "uid" not in session:
        return redirect("/login")
def admin_only():
    if not me() or me()["role"] != "admin":
        log("DENIED", f"admin area {request.path}"); abort(403)
def perm(doc_id, uid):
    d = q1("SELECT owner_id FROM docs WHERE id=?", doc_id)
    if not d: return None
    if d["owner_id"] == uid: return "owner"
    s = q1("SELECT role,expires FROM shares WHERE doc_id=? AND user_id=?", doc_id, uid)
    if s and (s["expires"] is None or s["expires"] > time.time()): return s["role"]
    return None
def require(doc_id, allowed):  # checked on EVERY document operation; 404 hides existence
    p = perm(doc_id, session["uid"])
    if p not in allowed:
        log("DENIED", f"{request.endpoint} doc={doc_id}"); abort(404)
    return q1("SELECT * FROM docs WHERE id=?", doc_id), p

# ---------- views ----------
BASE = """<!doctype html><title>SDMS</title><body style="font-family:sans-serif;max-width:800px;margin:2em auto">
<nav>{% if u %}<b>{{u}}</b> | <a href="/">Docs</a> {% if admin %}| <a href="/audit">Audit</a>{% endif %}
<form method=post action=/logout style=display:inline><input type=hidden name=csrf value="{{c}}"><button>Logout</button></form>{% endif %}</nav><hr>
{{body|safe}}</body>"""
def page(body, **ctx):
    u = me()
    return render_template_string(BASE, body=render_template_string(body, c=session["csrf"], **ctx),
                                  u=u["username"] if u else None, admin=u and u["role"] == "admin", c=session["csrf"])
def post_form(path, fields, btn): 
    return f'<form method=post action="{path}"><input type=hidden name=csrf value="{{{{c}}}}">{fields}<button>{btn}</button></form>'

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u, p = request.form["username"].strip(), request.form["password"]
        if len(u) < 3 or len(p) < 10: return page("<p>Username >=3, password >=10 chars</p>"), 400
        try: run("INSERT INTO users(username,pw) VALUES(?,?)", u, ph.hash(p))
        except sqlite3.IntegrityError: return page("<p>Username taken</p>"), 400
        log("REGISTER", u, user=u); return redirect("/login")
    return page(post_form("/register", "<input name=username placeholder=username><input name=password type=password placeholder=password>", "Register"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u, p = request.form["username"], request.form["password"]
        k = (request.remote_addr, u); n, t = attempts.get(k, (0, time.time()))
        if time.time() - t > 300: n, t = 0, time.time()
        if n >= 5: log("LOGIN_LOCKED", u, user=u); return page("<p>Too many attempts</p>"), 429
        r = q1("SELECT * FROM users WHERE username=?", u)
        try:
            if not r: raise VerifyMismatchError()
            ph.verify(r["pw"], p)
        except VerifyMismatchError:
            attempts[k] = (n + 1, t); log("LOGIN_FAIL", u, user=u); return page("<p>Invalid credentials</p>"), 401
        attempts.pop(k, None); session.clear(); session["uid"] = r["id"]; session["user"] = u
        session["csrf"] = secrets.token_hex(16); log("LOGIN_OK"); return redirect("/")
    return page(post_form("/login", "<input name=username placeholder=username><input name=password type=password placeholder=password>", "Login") + '<a href="/register">Register</a>')

@app.route("/logout", methods=["POST"])
def logout():
    log("LOGOUT"); session.clear(); return redirect("/login")

@app.route("/")
def index():
    uid = session["uid"]
    own = q("SELECT * FROM docs WHERE owner_id=?", uid)
    shared = q("SELECT d.*, s.role FROM docs d JOIN shares s ON s.doc_id=d.id WHERE s.user_id=? AND (s.expires IS NULL OR s.expires>?)", uid, time.time())
    return page("""<h3>Upload</h3><form method=post action=/upload enctype=multipart/form-data>
<input type=hidden name=csrf value="{{c}}"><input type=file name=file><button>Upload</button></form>
<h3>My documents</h3>{% for d in own %}<p>{{d.name}} <a href="/doc/{{d.id}}">download</a> <a href="/doc/{{d.id}}/manage">manage</a> <a href="/doc/{{d.id}}/verify">verify</a></p>{% endfor %}
<h3>Shared with me</h3>{% for d in shared %}<p>{{d.name}} ({{d.role}}) <a href="/doc/{{d.id}}">download</a></p>{% endfor %}""", own=own, shared=shared)

@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if not f or not f.filename: abort(400)
    data = f.read(); did = str(uuid.uuid4())  # random, unguessable id
    ct, wkey = encrypt_doc(did, data)         # encrypt BEFORE anything touches disk
    open(fpath(did), "wb").write(ct)
    run("INSERT INTO docs VALUES(?,?,?,?,?,?)", did, session["uid"], os.path.basename(f.filename)[:100], hashlib.sha256(data).hexdigest(), wkey, int(time.time()))
    log("UPLOAD", f"doc={did} size={len(data)}"); return redirect("/")

def _read(did, d):
    try:
        pt = decrypt_doc(did, open(fpath(did), "rb").read(), d["wkey"])
        if hashlib.sha256(pt).hexdigest() != d["sha256"]: raise InvalidTag()
        return pt
    except (InvalidTag, FileNotFoundError):
        log("INTEGRITY_FAIL", f"doc={did}"); return None

@app.route("/doc/<did>")
def download(did):
    d, _ = require(did, {"owner", "editor", "viewer"})
    pt = _read(did, d)
    if pt is None: return "Integrity check failed: document was modified or is missing", 409
    log("DOWNLOAD", f"doc={did}")
    return send_file(io.BytesIO(pt), as_attachment=True, download_name=d["name"])

@app.route("/doc/<did>/verify")
def verify(did):
    d, _ = require(did, {"owner", "editor", "viewer"})
    ok = _read(did, d) is not None; log("VERIFY", f"doc={did} ok={ok}")
    return page("<p>{{m}}</p>", m="Integrity OK" if ok else "TAMPERED / MISSING"), (200 if ok else 409)

@app.route("/doc/<did>/update", methods=["POST"])
def update(did):
    d, _ = require(did, {"owner", "editor"})
    data = request.files["file"].read(); ct, wkey = encrypt_doc(did, data)  # fresh DEK each version
    open(fpath(did), "wb").write(ct)
    run("UPDATE docs SET sha256=?, wkey=? WHERE id=?", hashlib.sha256(data).hexdigest(), wkey, did)
    log("UPDATE", f"doc={did}"); return redirect("/")

@app.route("/doc/<did>/delete", methods=["POST"])
def delete(did):
    require(did, {"owner"})
    try: os.remove(fpath(did))
    except FileNotFoundError: pass
    run("DELETE FROM docs WHERE id=?", did); run("DELETE FROM shares WHERE doc_id=?", did)
    log("DELETE", f"doc={did}"); return redirect("/")

@app.route("/doc/<did>/manage")
def manage(did):
    d, _ = require(did, {"owner"})
    sh = q("SELECT u.username,s.role,s.expires FROM shares s JOIN users u ON u.id=s.user_id WHERE s.doc_id=?", did)
    return page("""<h3>{{d.name}}</h3><h4>Share</h4>""" + post_form(f"/doc/{did}/share", "<input name=username placeholder=username><select name=role><option>viewer<option>editor</select><input name=hours placeholder='expiry hours (optional)'>", "Share") +
        """<h4>Shared with</h4>{% for s in sh %}<p>{{s.username}} - {{s.role}} <form method=post action="/doc/{{d.id}}/revoke" style=display:inline>
<input type=hidden name=csrf value="{{c}}"><input type=hidden name=username value="{{s.username}}"><button>Revoke</button></form></p>{% endfor %}
<h4>Update content</h4><form method=post action="/doc/{{d.id}}/update" enctype=multipart/form-data><input type=hidden name=csrf value="{{c}}"><input type=file name=file><button>Update</button></form>
""" + post_form(f"/doc/{did}/delete", "", "Delete document"), d=d, sh=sh)

@app.route("/doc/<did>/share", methods=["POST"])
def share(did):
    require(did, {"owner"})
    t = q1("SELECT id FROM users WHERE username=?", request.form["username"])
    role = request.form["role"]
    if not t or role not in ("viewer", "editor") or t["id"] == session["uid"]: abort(400)
    h = request.form.get("hours", "").strip()
    exp = int(time.time() + float(h) * 3600) if h else None
    run("INSERT OR REPLACE INTO shares VALUES(?,?,?,?)", did, t["id"], role, exp)
    log("SHARE", f"doc={did} to={request.form['username']} role={role} exp={exp}"); return redirect(f"/doc/{did}/manage")

@app.route("/doc/<did>/revoke", methods=["POST"])
def revoke(did):
    require(did, {"owner"})
    t = q1("SELECT id FROM users WHERE username=?", request.form["username"])
    if t: run("DELETE FROM shares WHERE doc_id=? AND user_id=?", did, t["id"])
    log("REVOKE", f"doc={did} from={request.form['username']}"); return redirect(f"/doc/{did}/manage")

@app.route("/audit")
def audit():  # admin sees activity + metadata only, never document contents
    admin_only()
    bad = verify_chain()
    rows = q("SELECT * FROM audit ORDER BY id DESC LIMIT 200")
    return page("""<h3>Audit log</h3><p>Chain: {% if bad %}<b style=color:red>BROKEN at entry {{bad}}</b>{% else %}intact{% endif %}</p>
<table border=1 cellpadding=3>{% for r in rows %}<tr><td>{{r.id}}<td>{{r.ts}}<td>{{r.user}}<td>{{r.action}}<td>{{r.detail}}</tr>{% endfor %}</table>""", rows=rows, bad=bad)

init_db()
if __name__ == "__main__":
    app.run(debug=False)  # use HTTPS reverse proxy + SESSION_COOKIE_SECURE=True in production
