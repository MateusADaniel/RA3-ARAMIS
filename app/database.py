# =============================================================
# database.py — configura a conexão com o banco de dados.
#
# Mecanismo de segurança relacionado: OWASP A03 (Injection).
# Usar o ORM SQLAlchemy garante que todas as queries sejam
# parametrizadas, eliminando a possibilidade de SQL Injection
# por concatenação de strings.
#
# Portabilidade: DATABASE_URL vem da variável de ambiente.
# - Em produção/dev: mysql+pymysql://... (MariaDB no container)
# - Em testes/CI: sqlite:// (banco em memória, sem serviço externo)
# =============================================================

import os
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker, DeclarativeBase

# Lê a URL do banco da variável de ambiente; usa SQLite em memória
# como fallback seguro para não quebrar se rodar fora do container.
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./blog_dev.db")

# check_same_thread=False é necessário apenas para SQLite (multi-thread do FastAPI).
# Para outros bancos o argumento é ignorado.
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args)

# SessionLocal é a "fábrica" de sessões; cada requisição recebe sua própria sessão.
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    """Classe base para todos os modelos SQLAlchemy do projeto."""
    pass


def get_db():
    """
    Dependência do FastAPI: abre uma sessão de banco por requisição
    e garante que ela seja fechada ao final (padrão Unit of Work).
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def verificar_conexao() -> bool:
    """Testa se o banco está acessível. Usado no health-check da rota GET /."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
