import os, sqlite3, secrets, time
from functools import wraps
from flask import Flask, g, request, session, redirect, url_for, render_template, jsonify, abort
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
# SECRET_KEY vem do ambiente (nunca fica no codigo)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("PRODUCTION") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 12,
)
DB = os.environ.get("DATABASE_PATH", "fretes.db")
STATUS = ("Agendado", "Em andamento", "Concluído", "Cancelado")
TIPOS = ("Frete", "Mudança")

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS fretes(
      id INTEGER PRIMARY KEY, data TEXT NOT NULL, tipo TEXT NOT NULL, cliente TEXT NOT NULL,
      origem TEXT NOT NULL, destino TEXT NOT NULL, valor REAL NOT NULL, custos REAL NOT NULL DEFAULT 0,
      status TEXT NOT NULL, observacoes TEXT DEFAULT '');
    CREATE INDEX IF NOT EXISTS idx_fretes_data ON fretes(data);
    CREATE TABLE IF NOT EXISTS tentativas(ip TEXT NOT NULL, ts REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_tentativas_ip ON tentativas(ip);""")
    c.commit(); c.close()

def create_user(username, password):
    init_db()
    c = sqlite3.connect(DB)
    c.execute("INSERT OR REPLACE INTO users(username,password_hash) VALUES(?,?)",
              (username, generate_password_hash(password)))
    c.commit(); c.close()

def login_required(f):
    @wraps(f)
    def inner(*a, **k):
        if "uid" not in session:
            if request.path.startswith("/api/"):
                return jsonify(error="Não autenticado"), 401
            return redirect(url_for("login"))
        if request.method in ("POST", "PUT", "DELETE"):
            if request.headers.get("X-CSRF-Token") != session.get("csrf"):
                abort(403)
        return f(*a, **k)
    return inner

@app.route("/sw.js")
def sw():
    r = app.send_static_file("sw.js")
    r.headers["Service-Worker-Allowed"] = "/"
    r.headers["Content-Type"] = "application/javascript"
    return r

@app.after_request
def headers(r):
    r.headers["Cache-Control"] = "no-store"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    return r

MAX_TENTATIVAS = 5
JANELA = 15 * 60  # segundos

@app.route("/login", methods=["GET", "POST"])
def login():
    erro = None
    if request.method == "POST":
        ip = request.remote_addr or "?"
        agora = time.time()
        d = db()
        d.execute("DELETE FROM tentativas WHERE ts < ?", (agora - JANELA,))
        rows = d.execute("SELECT ts FROM tentativas WHERE ip=? ORDER BY ts", (ip,)).fetchall()
        if len(rows) >= MAX_TENTATIVAS:
            d.commit()
            minutos = int(rows[0]["ts"] + JANELA - agora) // 60 + 1
            return render_template("login.html", erro=f"Muitas tentativas. Tente novamente em {minutos} minuto(s)."), 429
        u = d.execute("SELECT * FROM users WHERE username=?", (request.form.get("username", "").strip(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form.get("password", "")):
            d.execute("DELETE FROM tentativas WHERE ip=?", (ip,)); d.commit()
            session.clear(); session.permanent = True
            session["uid"] = u["id"]; session["user"] = u["username"]
            session["csrf"] = secrets.token_hex(16)
            return redirect(url_for("index"))
        d.execute("INSERT INTO tentativas(ip, ts) VALUES(?, ?)", (ip, agora)); d.commit()
        erro = "Usuário ou senha inválidos."
    return render_template("login.html", erro=erro)

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def index():
    return render_template("index.html", user=session["user"], csrf=session["csrf"], status=STATUS, tipos=TIPOS)

def parse(d):
    try:
        data = str(d.get("data", ""))
        if len(data) != 10: raise ValueError
        v = {"data": data, "tipo": d.get("tipo"), "cliente": str(d.get("cliente", "")).strip(),
             "origem": str(d.get("origem", "")).strip(), "destino": str(d.get("destino", "")).strip(),
             "valor": float(d.get("valor")), "custos": float(d.get("custos") or 0),
             "status": d.get("status"), "observacoes": str(d.get("observacoes", "")).strip()[:500]}
    except (TypeError, ValueError):
        return None
    if v["tipo"] not in TIPOS or v["status"] not in STATUS: return None
    if not (v["cliente"] and v["origem"] and v["destino"]): return None
    if v["valor"] < 0 or v["custos"] < 0: return None
    return v

COLS = ["data", "tipo", "cliente", "origem", "destino", "valor", "custos", "status", "observacoes"]

@app.get("/api/fretes")
@login_required
def listar():
    ini = request.args.get("inicio", "0000-01-01"); fim = request.args.get("fim", "9999-12-31")
    rows = db().execute("SELECT * FROM fretes WHERE data BETWEEN ? AND ? ORDER BY data DESC, id DESC", (ini, fim)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/fretes")
@login_required
def criar():
    v = parse(request.get_json(silent=True) or {})
    if not v: return jsonify(error="Dados inválidos"), 400
    cur = db().execute(f"INSERT INTO fretes({','.join(COLS)}) VALUES({','.join('?'*len(COLS))})", [v[c] for c in COLS])
    db().commit()
    return jsonify(id=cur.lastrowid), 201

@app.put("/api/fretes/<int:i>")
@login_required
def editar(i):
    v = parse(request.get_json(silent=True) or {})
    if not v: return jsonify(error="Dados inválidos"), 400
    db().execute(f"UPDATE fretes SET {','.join(c+'=?' for c in COLS)} WHERE id=?", [v[c] for c in COLS] + [i])
    db().commit()
    return jsonify(ok=True)

@app.delete("/api/fretes/<int:i>")
@login_required
def excluir(i):
    db().execute("DELETE FROM fretes WHERE id=?", (i,)); db().commit()
    return jsonify(ok=True)

@app.cli.command("create-user")
def cli_create_user():
    """Cria/atualiza usuário: flask create-user"""
    import getpass
    u = input("Usuário: ").strip(); p = getpass.getpass("Senha (mín. 6 caracteres): ")
    if len(p) < 6: raise SystemExit("Senha muito curta.")
    create_user(u, p); print("Usuário salvo.")

init_db()
if __name__ == "__main__":
    app.run(debug=False)
