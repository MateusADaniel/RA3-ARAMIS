# =============================================================
# models.py — Tabelas do banco de dados via ORM SQLAlchemy.
#
# Mecanismo de segurança: OWASP A03 (Injection / CWE-89).
# O ORM gera queries parametrizadas automaticamente — nunca
# concatenamos dados do usuário diretamente no SQL.
#
# Tipos portáveis (String, Text, Integer, DateTime) garantem que
# os mesmos modelos rodem em MariaDB (produção) e SQLite (testes/CI).
# =============================================================

from datetime import datetime
from sqlalchemy import String, Text, Integer, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


class Usuario(Base):
    __tablename__ = "usuario"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # cognito_sub é a claim "sub" do JWT — identifica o usuário unicamente no Cognito
    cognito_sub: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    # role define o que o usuário pode fazer: "admin" ou "autor"
    role: Mapped[str] = mapped_column(String(20), default="autor")

    # Campos cifrados — preenchidos na Fatia 4 (criptografia híbrida RSA+AES).
    # Armazenados como base64 em Text: ilegíveis num SELECT direto no banco.
    telefone_cifrado: Mapped[str | None] = mapped_column(Text, nullable=True)
    chave_sessao_cifrada: Mapped[str | None] = mapped_column(Text, nullable=True)
    iv: Mapped[str | None] = mapped_column(Text, nullable=True)

    posts: Mapped[list["Post"]] = relationship("Post", back_populates="autor")
    comentarios: Mapped[list["Comentario"]] = relationship("Comentario", back_populates="autor")


class Post(Base):
    __tablename__ = "post"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    titulo: Mapped[str] = mapped_column(String(255), nullable=False)
    conteudo: Mapped[str] = mapped_column(Text, nullable=False)
    autor_id: Mapped[int] = mapped_column(Integer, ForeignKey("usuario.id"), nullable=False)
    criado_em: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    autor: Mapped["Usuario"] = relationship("Usuario", back_populates="posts")
    # cascade: apagar um post apaga todos os seus comentários automaticamente
    comentarios: Mapped[list["Comentario"]] = relationship(
        "Comentario", back_populates="post", cascade="all, delete-orphan"
    )


class Comentario(Base):
    __tablename__ = "comentario"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    texto: Mapped[str] = mapped_column(Text, nullable=False)
    post_id: Mapped[int] = mapped_column(Integer, ForeignKey("post.id"), nullable=False)
    autor_id: Mapped[int] = mapped_column(Integer, ForeignKey("usuario.id"), nullable=False)
    criado_em: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    post: Mapped["Post"] = relationship("Post", back_populates="comentarios")
    autor: Mapped["Usuario"] = relationship("Usuario", back_populates="comentarios")
