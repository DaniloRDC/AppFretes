import os, sqlite3, secrets, time, hashlib
from datetime import datetime, timezone, timedelta
from functools import wraps
from flask import Flask, g, request, session, redirect, url_for, render_template, jsonify, abort
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
COOKIE_SECURE = os.environ.get("PRODUCTION") == "1"
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    PERMANENT_SESSION_LIFETIME=60 * 60 * 12,
)
DB = os.environ.get("DATABASE_PATH", "fretes.db")
STATUS = ("Agendado", "Em andamento", "Concluído", "Cancelado")
TIPOS = ("Frete", "Mudança")
MAX_TENTATIVAS = 5
JANELA = 15 * 60

# --- Dispositivos confiaveis ---
COOKIE_CONFIANCA = "dispositivo_confiavel"
DIAS_CONFIANCA = 30
VALIDADE = DIAS_CONFIANCA * 24 * 60 * 60
# 1 = "Sair" revoga TODOS os dispositivos; 0 (padrao) = revoga so o dispositivo atual
LOGOUT_REVOGA_TODOS = os.environ.get("LOGOUT_REVOGA_TODOS") == "1"


def agora():
    return time.time()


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
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, ativo INTEGER NOT NULL DEFAULT 1);
    CREATE TABLE IF NOT EXISTS fretes(
      id INTEGER PRIMARY KEY, data TEXT NOT NULL, tipo TEXT NOT NULL, cliente TEXT NOT NULL,
      origem TEXT NOT NULL, destino TEXT NOT NULL, valor REAL NOT NULL, custos REAL NOT NULL DEFAULT 0,
      status TEXT NOT NULL, observacoes TEXT DEFAULT '');
    CREATE INDEX IF NOT EXISTS idx_fretes_data ON fretes(data);
    CREATE TABLE IF NOT EXISTS tentativas(ip TEXT NOT NULL, ts REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_tentativas_ip ON tentativas(ip);
    CREATE TABLE IF NOT EXISTS dispositivos(
      id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, token_hash TEXT UNIQUE NOT NULL,
      criado_em REAL NOT NULL, expira_em REAL NOT NULL, ultimo_uso REAL NOT NULL,
      user_agent TEXT DEFAULT '');
    CREATE INDEX IF NOT EXISTS idx_disp_user ON dispositivos(user_id);""")
    cols = [r[1] for r in c.execute("PRAGMA table_info(users)")]
    if "ativo" not in cols:
        c.execute("ALTER TABLE users ADD COLUMN ativo INTEGER NOT NULL DEFAULT 1")
    c.commit(); c.close()


def create_user(username, password):
    """Cria o usuario ou troca a senha (mantendo o mesmo id) e revoga os dispositivos confiaveis."""
    init_db()
    c = sqlite3.connect(DB)
    c.execute("INSERT INTO users(username,password_hash) VALUES(?,?) "
              "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash",
              (username, generate_password_hash(password)))
    uid = c.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()[0]
    c.execute("DELETE FROM dispositivos WHERE user_id=?", (uid,))
    c.commit(); c.close()


def set_user_active(username, ativo):
    init_db()
    c = sqlite3.connect(DB)
    cur = c.execute("UPDATE users SET ativo=? WHERE username=?", (1 if ativo else 0, username))
    if cur.rowcount and not ativo:
        c.execute("DELETE FROM dispositivos WHERE user_id=(SELECT id FROM users WHERE username=?)", (username,))
    c.commit(); c.close()
    return cur.rowcount > 0


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def usuario_ativo(uid):
    r = db().execute("SELECT ativo FROM users WHERE id=?", (uid,)).fetchone()
    return bool(r and r["ativo"])


def criar_confianca(uid, resp):
    token = secrets.token_urlsafe(32)
    t = agora()
    db().execute(
        "INSERT INTO dispositivos(user_id,token_hash,criado_em,expira_em,ultimo_uso,user_agent) VALUES(?,?,?,?,?,?)",
        (uid, hash_token(token), t, t + VALIDADE, t, request.headers.get("User-Agent", "")[:200]))
    db().commit()
    resp.set_cookie(COOKIE_CONFIANCA, token, max_age=VALIDADE, httponly=True,
                    secure=COOKIE_SECURE, samesite="Lax", path="/")


def apagar_cookie_confianca(resp):
    resp.delete_cookie(COOKIE_CONFIANCA, path="/", secure=COOKIE_SECURE, httponly=True, samesite="Lax")


def restaurar_sessao():
    """Se o cookie de dispositivo confiavel for valido, abre uma sessao nova. A validade
    (30 dias fixos desde a criacao) e conferida aqui, no servidor."""
    token = request.cookies.get(COOKIE_CONFIANCA)
    if not token:
        return False
    r = db().execute(
        "SELECT d.id AS did, d.user_id, d.expira_em, u.username, u.ativo FROM dispositivos d "
        "JOIN users u ON u.id=d.user_id WHERE d.token_hash=?", (hash_token(token),)).fetchone()
    if r and (r["expira_em"] <= agora() or not r["ativo"]):
        db().execute("DELETE FROM dispositivos WHERE id=?", (r["did"],)); db().commit()
        r = None
    if not r:
        g.limpar_confianca = True
        return False
    session.clear(); session.permanent = True
    session["uid"] = r["user_id"]; session["user"] = r["username"]
    session["csrf"] = secrets.token_hex(16)
    session["via_confianca"] = True  # gancho para exigir login completo em acoes sensiveis futuras
    db().execute("UPDATE dispositivos SET ultimo_uso=? WHERE id=?", (agora(), r["did"])); db().commit()
    return True


def login_required(f):
    @wraps(f)
    def inner(*a, **k):
        if "uid" in session and not usuario_ativo(session["uid"]):
            session.clear()
        if "uid" not in session:
            restaurar_sessao()
        if "uid" not in session:
            if request.path.startswith("/api/"):
                return jsonify(error="Não autenticado"), 401
            return redirect(url_for("login"))
        if request.method in ("POST", "PUT", "DELETE"):
            tok = request.headers.get("X-CSRF-Token") or request.form.get("csrf") or ""
            if not secrets.compare_digest(tok, session.get("csrf", "")):
                abort(403)
        return f(*a, **k)
    return inner


@app.after_request
def headers(r):
    r.headers["Cache-Control"] = "no-store"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    if g.get("limpar_confianca"):
        apagar_cookie_confianca(r)
    return r


@app.route("/sw.js")
def sw():
    r = app.send_static_file("sw.js")
    r.headers["Service-Worker-Allowed"] = "/"
    r.headers["Content-Type"] = "application/javascript"
    return r


@app.route("/login", methods=["GET", "POST"])
def login():
    erro = None
    if request.method == "GET":
        if ("uid" in session and usuario_ativo(session["uid"])) or restaurar_sessao():
            return redirect(url_for("index"))
    if request.method == "POST":
        ip = request.remote_addr or "?"
        t = agora()
        d = db()
        d.execute("DELETE FROM tentativas WHERE ts < ?", (t - JANELA,))
        rows = d.execute("SELECT ts FROM tentativas WHERE ip=? ORDER BY ts", (ip,)).fetchall()
        if len(rows) >= MAX_TENTATIVAS:
            d.commit()
            minutos = int(rows[0]["ts"] + JANELA - t) // 60 + 1
            return render_template("login.html", erro=f"Muitas tentativas. Tente novamente em {minutos} minuto(s)."), 429
        u = d.execute("SELECT * FROM users WHERE username=?", (request.form.get("username", "").strip(),)).fetchone()
        if u and u["ativo"] and check_password_hash(u["password_hash"], request.form.get("password", "")):
            d.execute("DELETE FROM tentativas WHERE ip=?", (ip,)); d.commit()
            session.clear(); session.permanent = True
            session["uid"] = u["id"]; session["user"] = u["username"]
            session["csrf"] = secrets.token_hex(16)
            resp = redirect(url_for("index"))
            if request.form.get("confiar") == "1":
                antigo = request.cookies.get(COOKIE_CONFIANCA)
                if antigo:
                    d.execute("DELETE FROM dispositivos WHERE token_hash=?", (hash_token(antigo),))
                criar_confianca(u["id"], resp)
            return resp
        d.execute("INSERT INTO tentativas(ip, ts) VALUES(?, ?)", (ip, t)); d.commit()
        erro = "Usuário ou senha inválidos."
    return render_template("login.html", erro=erro)


@app.post("/logout")
def logout():
    uid = session.get("uid")
    token = request.cookies.get(COOKIE_CONFIANCA)
    if token:
        db().execute("DELETE FROM dispositivos WHERE token_hash=?", (hash_token(token),))
    if uid and LOGOUT_REVOGA_TODOS:
        db().execute("DELETE FROM dispositivos WHERE user_id=?", (uid,))
    db().commit()
    session.clear()
    resp = redirect(url_for("login"))
    apagar_cookie_confianca(resp)
    return resp


@app.route("/")
@login_required
def index():
    return render_template("index.html", user=session["user"], csrf=session["csrf"], status=STATUS, tipos=TIPOS)


# --- Gestao de dispositivos confiaveis ---
BRT = timezone(timedelta(hours=-3))


def fmt(ts):
    return datetime.fromtimestamp(ts, BRT).strftime("%d/%m/%Y %H:%M")


def resumo_ua(ua):
    ua = ua or ""
    so = next((n for k, n in (("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"),
                              ("Windows", "Windows"), ("Mac OS", "macOS"), ("Linux", "Linux")) if k in ua), "Dispositivo")
    nav = next((n for k, n in (("Edg/", "Edge"), ("Firefox", "Firefox"), ("Chrome", "Chrome"),
                               ("Safari", "Safari")) if k in ua), "navegador")
    return f"{so} · {nav}"


@app.get("/dispositivos")
@login_required
def dispositivos():
    rows = db().execute(
        "SELECT id,criado_em,expira_em,ultimo_uso,user_agent,token_hash FROM dispositivos "
        "WHERE user_id=? AND expira_em>? ORDER BY ultimo_uso DESC", (session["uid"], agora())).fetchall()
    token = request.cookies.get(COOKIE_CONFIANCA)
    atual = hash_token(token) if token else None
    lista = [dict(id=r["id"], nome=resumo_ua(r["user_agent"]), criado=fmt(r["criado_em"]),
                  ultimo=fmt(r["ultimo_uso"]), expira=fmt(r["expira_em"]),
                  atual=(r["token_hash"] == atual)) for r in rows]
    return render_template("dispositivos.html", lista=lista, csrf=session["csrf"],
                           user=session["user"], dias=DIAS_CONFIANCA)


@app.post("/dispositivos/<int:i>/revogar")
@login_required
def revogar_dispositivo(i):
    db().execute("DELETE FROM dispositivos WHERE id=? AND user_id=?", (i, session["uid"]))
    db().commit()
    return redirect(url_for("dispositivos"))


@app.post("/dispositivos/revogar-todos")
@login_required
def revogar_todos():
    db().execute("DELETE FROM dispositivos WHERE user_id=?", (session["uid"],))
    db().commit()
    return redirect(url_for("dispositivos"))


# --- API de fretes (inalterada) ---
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


# --- Comandos de terminal ---
def validar_senha(p):
    # Ajuste aqui para a regra de senha que voce escolheu (6 digitos numericos, etc.)
    if len(p) < 6:
        raise SystemExit("Senha muito curta (mínimo 6 caracteres).")


@app.cli.command("create-user")
def cli_create_user():
    """Cria usuario ou troca a senha (revoga dispositivos confiaveis)."""
    import getpass
    u = input("Usuário: ").strip(); p = getpass.getpass("Senha: ")
    validar_senha(p)
    create_user(u, p); print("Usuário salvo. Dispositivos confiáveis revogados.")


@app.cli.command("disable-user")
def cli_disable_user():
    """Desativa a conta e revoga os dispositivos confiaveis."""
    u = input("Usuário: ").strip()
    print("Conta desativada." if set_user_active(u, False) else "Usuário não encontrado.")


@app.cli.command("enable-user")
def cli_enable_user():
    """Reativa a conta."""
    u = input("Usuário: ").strip()
    print("Conta reativada." if set_user_active(u, True) else "Usuário não encontrado.")


init_db()
if __name__ == "__main__":
    app.run(debug=False)
