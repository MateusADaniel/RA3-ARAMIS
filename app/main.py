# =============================================================
# main.py — ponto de entrada da aplicação FastAPI.
#
# Fatia 1 (Infra): app mínima que sobe, conecta no banco e
# responde {"status": "ok"}.
#
# As rotas de blog, autenticação e criptografia serão adicionadas
# nas fatias seguintes, mantendo este arquivo focado na
# configuração central (rate limiting, middleware, startup).
# =============================================================

from fastapi import FastAPI
from app.database import verificar_conexao

app = FastAPI(
    title="Blog Seguro — RA3-ARAMIS",
    description="Projeto acadêmico de blog com mecanismos OWASP Top 10.",
    version="0.1.0",
)


@app.get("/")
def raiz():
    """
    Rota de health-check.
    Verifica a conexão com o banco para confirmar que toda a
    infraestrutura (app + db) está operacional após o deploy.
    """
    banco_ok = verificar_conexao()
    return {
        "status": "ok",
        "banco": "conectado" if banco_ok else "erro",
    }
