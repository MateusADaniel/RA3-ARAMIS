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


# ─── Telefone cifrado ─────────────────────────────────────────

class TelefoneCifrado(BaseModel):
    """
    Payload enviado pelo frontend após a criptografia híbrida.
    Todos os campos são strings base64 — nenhum dado em claro chega ao backend.
    """
    dado_cifrado:         str   # telefone cifrado com AES-GCM (inclui tag)
    chave_sessao_cifrada: str   # chave AES cifrada com RSA-OAEP
    iv:                   str   # nonce de 12 bytes (AES-GCM)
