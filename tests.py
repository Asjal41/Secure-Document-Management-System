"""Part 3 security tests. Run: python tests.py  (uses a throwaway data dir)"""
import os, tempfile, sqlite3, re, io
os.environ["DMS_DATA"] = tempfile.mkdtemp()
import app as A
A.app.config["TESTING"] = True
res = []
def check(name, ok, info=""):
    res.append(ok); print(f"[{'PASS' if ok else 'FAIL'}] {name} {info}")
def client(): return A.app.test_client()
def csrf(c):
    c.get("/login")
    with c.session_transaction() as s: return s["csrf"]
def reg_login(c, u, p="Password#12345"):
    t = csrf(c); c.post("/register", data=dict(username=u, password=p, csrf=t))
    t = csrf(c); c.post("/login", data=dict(username=u, password=p, csrf=t))
    with c.session_transaction() as s: return s["csrf"]
def tok(c):
    with c.session_transaction() as s: return s["csrf"]

alice, bob, adm = client(), client(), client()
ta, tb = reg_login(alice, "alice"), reg_login(bob, "bob")
t = csrf(adm); adm.post("/login", data=dict(username="admin", password="Admin#12345", csrf=t)); tadm = tok(adm)
SECRET = b"TOP-SECRET-PLAINTEXT-MARKER-12345"
alice.post("/upload", data=dict(csrf=ta, file=(io.BytesIO(SECRET), "plan.txt")))
did = A.sqlite3.connect(A.DBP).execute("SELECT id FROM docs").fetchone()[0]

r = alice.get(f"/doc/{did}"); check("Owner can download", r.data == SECRET)
r = bob.get(f"/doc/{did}"); check("1 Unauthorized access blocked", r.status_code == 404, f"({r.status_code})")
r = bob.get("/doc/00000000-0000-0000-0000-000000000000"); r2 = bob.get(f"/doc/{did}")
check("2 Identifier manipulation: same response as nonexistent id", r.status_code == r2.status_code == 404)
blob = open(A.fpath(did), "rb").read(); dbdump = open(A.DBP, "rb").read()
check("3 Storage exposure: no plaintext in storage or DB", SECRET not in blob and SECRET not in dbdump, "(only ciphertext, name, size, hash visible)")
alice.post(f"/doc/{did}/share", data=dict(csrf=ta, username="bob", role="viewer"))
check("Shared viewer can download", bob.get(f"/doc/{did}").data == SECRET)
r1 = bob.post(f"/doc/{did}/delete", data=dict(csrf=tb)); r2 = bob.post(f"/doc/{did}/share", data=dict(csrf=tb, username="alice", role="editor"))
r3 = bob.post(f"/doc/{did}/update", data=dict(csrf=tb, file=(io.BytesIO(b"x"), "x")), content_type="multipart/form-data")
check("5 Privilege misuse: viewer cannot delete/share/update", r1.status_code == r2.status_code == r3.status_code == 404)
check("5 Privilege misuse: normal user cannot open audit", bob.get("/audit").status_code == 403)
check("Admin cannot read others' documents", adm.get(f"/doc/{did}").status_code == 404)
check("CSRF enforced", bob.post("/logout", data={}).status_code == 400)
alice.post(f"/doc/{did}/revoke", data=dict(csrf=ta, username="bob"))
check("6 Revocation: access denied afterwards", bob.get(f"/doc/{did}").status_code == 404, "(limitation: copies already downloaded stay with bob)")
orig = blob; b = bytearray(blob); b[20] ^= 1; open(A.fpath(did), "wb").write(bytes(b))
r = alice.get(f"/doc/{did}"); check("4 Modified file detected", r.status_code == 409)
open(A.fpath(did), "wb").write(orig)
check("Restored file passes integrity", alice.get(f"/doc/{did}").data == SECRET)
with A.app.app_context():
    A.app.test_request_context().push()
    check("Audit chain intact before tampering", A.verify_chain() is None)
c = sqlite3.connect(A.DBP); c.execute("UPDATE audit SET detail='nothing happened' WHERE id=3"); c.commit()
r = adm.get("/audit"); check("7 Audit tampering detected", b"BROKEN at entry 3" in r.data, "(limitation: deleting the LAST rows needs external head-hash anchoring)")
for _ in range(6): client().post("/login", data=dict(username="alice", password="bad", csrf=csrf(client())))
c2 = client(); t2 = csrf(c2)
for _ in range(6): r = c2.post("/login", data=dict(username="alice", password="bad", csrf=t2))
check("Brute-force lockout", r.status_code == 429)
print(f"\n{sum(res)}/{len(res)} passed")
