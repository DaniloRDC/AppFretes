# Fretes & Mudanças
Flask + SQLite + Chart.js (CDN). Senhas com hash (Werkzeug/scrypt); sessão por cookie assinado.

## Rodar localmente
    python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    export SECRET_KEY="$(python -c 'import secrets;print(secrets.token_hex(32))')"
    flask --app app create-user      # cria usuário (senha pedida no terminal)
    flask --app app run              # http://127.0.0.1:5000

## Publicar (ex.: Render / Railway / Fly.io)
- Start command: `gunicorn app:app`
- Variáveis: `SECRET_KEY` (aleatória), `PRODUCTION=1` (cookie só via HTTPS), `DATABASE_PATH=/data/fretes.db`
- Anexe um disco persistente em `/data` (SQLite é um arquivo) e crie o usuário pelo shell do serviço: `flask --app app create-user`
- Faça backup periódico do arquivo .db.
