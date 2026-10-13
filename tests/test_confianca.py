import os, sys, time, sqlite3
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("DATABASE_PATH", os.path.join(ROOT, "_import_test.db"))
sys.path.insert(0, ROOT)
import app as A

PW = "senha-123456"
DIA = 24 * 60 * 60


@pytest.fixture
def mod(tmp_path, monkeypatch):
    monkeypatch.setattr(A, "DB", str(tmp_path / "t.db"))
    A.init_db()
    A.create_user("ana", PW)
    A.create_user("bob", "outra-senha-1")
    return A


def n_disp(mod, user="ana"):
    c = sqlite3.connect(mod.DB)
    n = c.execute("SELECT COUNT(*) FROM dispositivos WHERE user_id=(SELECT id FROM users WHERE username=?)", (user,)).fetchone()[0]
    c.close(); return n


def entrar(c, confiar=True, user="ana", pw=PW):
    d = {"username": user, "password": pw}
    if confiar: d["confiar"] = "1"
    return c.post("/login", data=d)


def token_do(c):
    ck = c.get_cookie(A.COOKIE_CONFIANCA)
    return ck.value if ck else None


def novo_cliente_com(mod, token):
    c = mod.app.test_client()
    c.set_cookie(mod.COOKIE_CONFIANCA, token)
    return c


def csrf(c):
    with c.session_transaction() as s:
        return s["csrf"]


def tempo(monkeypatch, mod, delta):
    base = time.time()
    monkeypatch.setattr(mod, "agora", lambda: base + delta)


def test_login_sem_opcao_preserva_fluxo_atual(mod):
    c = mod.app.test_client()
    r = entrar(c, confiar=False)
    assert r.status_code == 302 and token_do(c) is None
    assert n_disp(mod) == 0
    assert c.get("/").status_code == 200
    novo = mod.app.test_client()
    assert novo.get("/").status_code == 302
    assert novo.get("/api/fretes").status_code == 401


def test_login_com_opcao_cria_cookie_seguro_e_guarda_so_hash(mod, monkeypatch):
    monkeypatch.setattr(mod, "COOKIE_SECURE", True)
    c = mod.app.test_client()
    r = entrar(c)
    sc = [h for h in r.headers.getlist("Set-Cookie") if h.startswith(mod.COOKIE_CONFIANCA)][0]
    assert "HttpOnly" in sc and "Secure" in sc and "SameSite=Lax" in sc
    assert f"Max-Age={30 * DIA}" in sc
    token = sc.split("=", 1)[1].split(";", 1)[0]
    assert len(token) >= 40
    con = sqlite3.connect(mod.DB)
    h, = con.execute("SELECT token_hash FROM dispositivos").fetchone()
    dump = " ".join(str(v) for row in con.execute("SELECT * FROM dispositivos") for v in row)
    con.close()
    assert h != token and len(h) == 64 and token not in dump


def test_reconhece_dispositivo_dentro_do_prazo(mod, monkeypatch):
    c = mod.app.test_client(); entrar(c); tk = token_do(c)
    tempo(monkeypatch, mod, 29 * DIA)
    novo = novo_cliente_com(mod, tk)
    assert novo.get("/").status_code == 200
    assert novo.get("/api/fretes").status_code == 200
    assert novo.get("/login").status_code == 302


def test_expira_apos_30_dias_sem_renovar(mod, monkeypatch):
    c = mod.app.test_client(); entrar(c); tk = token_do(c)
    tempo(monkeypatch, mod, 29 * DIA)
    assert novo_cliente_com(mod, tk).get("/").status_code == 200  # uso no dia 29 nao renova
    tempo(monkeypatch, mod, 30 * DIA + 1)
    novo = novo_cliente_com(mod, tk)
    r = novo.get("/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert novo.get("/api/fretes").status_code == 401
    assert n_disp(mod) == 0
    assert any("Expires=Thu, 01 Jan 1970" in h or "Max-Age=0" in h for h in r.headers.getlist("Set-Cookie"))


def test_revogacao_individual_e_de_todos(mod):
    c = mod.app.test_client(); entrar(c); tk = token_do(c)
    c2 = mod.app.test_client(); entrar(c2); tk2 = token_do(c2)
    assert n_disp(mod) == 2
    pagina = c.get("/dispositivos")
    assert pagina.status_code == 200 and b"este aparelho" in pagina.data
    con = sqlite3.connect(mod.DB)
    did = con.execute("SELECT id FROM dispositivos WHERE token_hash=?", (mod.hash_token(tk),)).fetchone()[0]; con.close()
    assert c.post(f"/dispositivos/{did}/revogar", data={"csrf": csrf(c)}).status_code == 302
    assert novo_cliente_com(mod, tk).get("/").status_code == 302
    assert novo_cliente_com(mod, tk2).get("/").status_code == 200
    novo = novo_cliente_com(mod, tk2); novo.get("/")
    novo.post("/dispositivos/revogar-todos", data={"csrf": csrf(novo)})
    assert n_disp(mod) == 0
    assert novo_cliente_com(mod, tk2).get("/").status_code == 302


def test_revogar_exige_csrf_e_nao_atinge_outro_usuario(mod):
    c = mod.app.test_client(); entrar(c); tk = token_do(c)
    con = sqlite3.connect(mod.DB)
    did = con.execute("SELECT id FROM dispositivos").fetchone()[0]; con.close()
    assert c.post(f"/dispositivos/{did}/revogar", data={}).status_code == 403
    b = mod.app.test_client(); entrar(b, confiar=False, user="bob", pw="outra-senha-1")
    b.post(f"/dispositivos/{did}/revogar", data={"csrf": csrf(b)})
    assert n_disp(mod) == 1


def test_troca_de_senha_invalida_dispositivos(mod):
    c = mod.app.test_client(); entrar(c); tk = token_do(c)
    assert novo_cliente_com(mod, tk).get("/").status_code == 200
    mod.create_user("ana", "nova-senha-99")
    assert n_disp(mod) == 0
    assert novo_cliente_com(mod, tk).get("/").status_code == 302
    assert entrar(mod.app.test_client(), confiar=False).status_code == 200  # senha antiga recusada
    assert entrar(mod.app.test_client(), confiar=False, pw="nova-senha-99").status_code == 302


def test_desativar_conta_invalida_dispositivos_e_sessao(mod):
    c = mod.app.test_client(); entrar(c); tk = token_do(c)
    assert mod.set_user_active("ana", False)
    assert n_disp(mod) == 0
    assert novo_cliente_com(mod, tk).get("/").status_code == 302
    assert c.get("/api/fretes").status_code == 401          # sessao aberta tambem cai
    assert entrar(mod.app.test_client(), confiar=False).status_code == 200  # nao loga


def test_sair_revoga_apenas_este_dispositivo(mod):
    a = mod.app.test_client(); entrar(a); ta = token_do(a)
    b = mod.app.test_client(); entrar(b); tb = token_do(b)
    assert a.post("/logout").status_code == 302
    assert novo_cliente_com(mod, ta).get("/").status_code == 302
    assert novo_cliente_com(mod, tb).get("/").status_code == 200


def test_sair_revoga_todos_quando_configurado(mod, monkeypatch):
    monkeypatch.setattr(mod, "LOGOUT_REVOGA_TODOS", True)
    a = mod.app.test_client(); entrar(a)
    b = mod.app.test_client(); entrar(b); tb = token_do(b)
    a.post("/logout")
    assert novo_cliente_com(mod, tb).get("/").status_code == 302


def test_sessao_restaurada_continua_exigindo_csrf(mod):
    c = mod.app.test_client(); entrar(c); tk = token_do(c)
    novo = novo_cliente_com(mod, tk)
    corpo = dict(data="2026-10-05", tipo="Frete", cliente="A", origem="x", destino="y",
                 valor=100, custos=10, status="Concluído")
    assert novo.post("/api/fretes", json=corpo).status_code == 403
    assert novo.post("/api/fretes", json=corpo, headers={"X-CSRF-Token": csrf(novo)}).status_code == 201


def test_cookie_invalido_e_ignorado_e_limpo(mod):
    novo = novo_cliente_com(mod, "token-forjado-que-nao-existe")
    r = novo.get("/")
    assert r.status_code == 302
    assert any(mod.COOKIE_CONFIANCA in h for h in r.headers.getlist("Set-Cookie"))


def test_confianca_nao_pula_limite_de_tentativas(mod):
    c = mod.app.test_client()
    for _ in range(mod.MAX_TENTATIVAS):
        entrar(c, confiar=True, pw="errada")
    assert entrar(c, confiar=True).status_code == 429
    assert token_do(c) is None
