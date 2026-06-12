# =============================================================
# schemas.py — Validação e serialização de dados com Pydantic.
#
# Mecanismos de segurança implementados:
#
#   A03 — Injection (CWE-89)
#     Field() define comprimento mínimo e máximo de cada campo de entrada.
#     Validadores rejeitam strings compostas apenas de espaços em branco.
#     Payloads fora dos limites recebem HTTP 422 antes de tocar o ORM.
#
#   A01 — Broken Access Control (CWE-862)
#     PostCriar e ComentarioCriar NÃO expõem autor_id — o ID do autor é
#     sempre extraído do token JWT (usuario.id), nunca do corpo da requisição.
#     Assim um usuário não pode criar conteúdo em nome de outro.
#
#   A02 — Cryptographic Failures (CWE-311)
#     TelefoneCifrado define tamanhos máximos compatíveis com RSA-2048 +
#     AES-GCM 256-bit; payloads fora desses limites são rejeitados antes
#     de qualquer operação criptográfica.
#
#   A04 — Insecure Design (CWE-770)
#     Limites de tamanho em todos os campos impedem que payloads gigantes
#     esgotem memória ou saturem o banco — complementam o rate limiting.
# =============================================================

from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field, field_validator


class UsuarioLer(BaseModel):
    id: int
    email: str
    role: str

    model_config = ConfigDict(from_attributes=True)


# ─── Comentário ──────────────────────────────────────────────

class ComentarioCriar(BaseModel):
    """Schema de entrada para criação de comentário — validado antes do ORM."""

    # A03: mínimo 1 caractere real, máximo 5 000 — bloqueia vazio e payloads gigantes
    texto: str = Field(
        ...,
        min_length=1,
        max_length=5_000,
        description="Texto do comentário (máx 5 000 caracteres)",
    )

    @field_validator("texto")
    @classmethod
    def sem_apenas_espaco(cls, v: str) -> str:
        # A03: strip garante que "   " não passe pelo min_length=1
        v = v.strip()
        if not v:
            raise ValueError("O comentário não pode conter apenas espaços em branco")
        return v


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
    """Schema de entrada para criação de post — validado antes do ORM."""

    # A03: título respeita o VARCHAR(255) do banco; conteúdo limitado a 50 000 chars
    titulo: str = Field(
        ...,
        min_length=1,
        max_length=255,
        description="Título do post (máx 255 caracteres)",
    )
    conteudo: str = Field(
        ...,
        min_length=1,
        max_length=50_000,
        description="Corpo do post (máx 50 000 caracteres)",
    )

    @field_validator("titulo", "conteudo")
    @classmethod
    def sem_apenas_espaco(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("O campo não pode conter apenas espaços em branco")
        return v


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
    Payload enviado pelo frontend após a criptografia híbrida (Fatia 4).
    Todos os campos são strings base64 — nenhum dado em claro chega ao backend.

    A02 / CWE-311: tamanhos máximos derivados da matemática dos algoritmos:
      - RSA-2048 produz 256 bytes → ~344 chars base64 para chave_sessao_cifrada.
      - AES-GCM 256-bit: IV de 12 bytes → 16 chars base64.
      - Ciphertext do telefone (≤ ~20 chars) + tag GCM (16 bytes) → < 100 chars base64.
    Limites generosos cabem o dado real mas rejeitam payloads absurdos.
    """

    # Telefone cifrado com AES-GCM (ciphertext || tag de 16 bytes)
    dado_cifrado: str = Field(
        ...,
        min_length=1,
        max_length=2_000,
        description="Telefone cifrado com AES-GCM (base64)",
    )
    # Chave AES-256 cifrada com RSA-OAEP: RSA-2048 → 256 bytes → 344 chars base64
    chave_sessao_cifrada: str = Field(
        ...,
        min_length=1,
        max_length=500,
        description="Chave AES cifrada com RSA-OAEP (base64)",
    )
    # Nonce AES-GCM: 12 bytes → 16 chars base64
    iv: str = Field(
        ...,
        min_length=1,
        max_length=100,
        description="IV/nonce de 12 bytes em base64",
    )
