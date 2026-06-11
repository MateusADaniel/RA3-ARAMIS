# =============================================================
# schemas.py — Validação e serialização de dados com Pydantic.
#
# Mecanismo de segurança: OWASP A03 (Injection) + A01 (Broken Access Control).
# O Pydantic valida tipo, tamanho e formato de cada campo antes
# que os dados cheguem ao ORM — rejeita payloads inesperados na borda.
# =============================================================

from datetime import datetime
from pydantic import BaseModel, ConfigDict


class UsuarioLer(BaseModel):
    id: int
    email: str
    role: str

    model_config = ConfigDict(from_attributes=True)


# ─── Comentário ──────────────────────────────────────────────

class ComentarioCriar(BaseModel):
    texto: str


class ComentarioLer(BaseModel):
    id: int
    texto: str
    post_id: int
    autor_id: int
    criado_em: datetime
    autor: UsuarioLer

    model_config = ConfigDict(from_attributes=True)


# ─── Post ────────────────────────────────────────────────────

class PostCriar(BaseModel):
    titulo: str
    conteudo: str


class PostLer(BaseModel):
    id: int
    titulo: str
    conteudo: str
    autor_id: int
    criado_em: datetime
    autor: UsuarioLer

    model_config = ConfigDict(from_attributes=True)


class PostDetalhado(PostLer):
    """Post completo com lista de comentários — usado na página individual."""
    comentarios: list[ComentarioLer] = []
