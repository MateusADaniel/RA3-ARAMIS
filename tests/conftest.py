# =============================================================
# conftest.py — Configuração compartilhada dos testes (pytest).
#
# Como funciona o "modo teste" (sem precisar do Cognito real):
#   1. Definimos TEST_SECRET antes de importar a app.
#   2. auth.validar_token() detecta TEST_SECRET e aceita JWTs
#      locais assinados com HS256 — simulando o Cognito.
#   3. O banco usa SQLite em arquivo temporário, recriado a cada
#      execução — nenhum serviço externo é necessário (ideal p/ CI).
# =============================================================

import os

# IMPORTANTE: variáveis de ambiente ANTES de importar a app,
# pois auth.py e database.py as leem no momento do import.
os.environ["TEST_SECRET"] = "segredo-apenas-para-testes"
os.environ["DATABASE_URL"] = "sqlite:///./test_blog.db"

import pytest
from jose import jwt
from fastapi.testclient import TestClient

from app.main import app
from app.database import Base, engine


def gerar_token(sub: str, email: str, grupos: list[str] | None = None) -> str:
    """Gera um JWT de teste imitando as claims que o Cognito emitiria."""
    claims = {"sub": sub, "email": email}
    if grupos:
        claims["cognito:groups"] = grupos
    return jwt.encode(claims, "segredo-apenas-para-testes", algorithm="HS256")


# Tokens reutilizados pelos testes: um admin e dois autores comuns
TOKEN_ADMIN  = gerar_token("sub-admin",  "admin@teste.com", ["admin"])
TOKEN_AUTOR  = gerar_token("sub-autor",  "autor@teste.com")
TOKEN_AUTOR2 = gerar_token("sub-autor2", "autor2@teste.com")


def auth(token: str) -> dict:
    """Atalho: monta o header Authorization: Bearer <token>."""
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def client():
    """
    Cria um TestClient novo para CADA teste, com banco zerado.
    O 'with' dispara o lifespan da app (gera chaves RSA + cria tabelas).
    """
    # Banco limpo: derruba e recria todas as tabelas
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    # Zera o contador do rate limiting entre testes,
    # senão um teste "gastaria" a cota do outro.
    app.state.limiter.reset()

    with TestClient(app) as c:
        yield c
