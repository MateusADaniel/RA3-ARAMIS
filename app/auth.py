# =============================================================
# auth.py — Autenticação JWT (Cognito) e autorização por papel.
#
# Mecanismo: OWASP A07 — Identification and Authentication Failures (CWE-287).
# Fluxo Authorization Code com cliente CONFIDENCIAL:
#   1. /login   → redireciona para a Hosted UI do Cognito
#   2. Cognito  → autentica e devolve um código de autorização único
#   3. /callback→ troca o código por tokens usando client_id + client_secret
#   4. Backend  → valida o ID Token contra o JWKS público do Cognito:
#                 assinatura RS256, iss (nosso User Pool), aud (nosso client),
#                 exp (não expirado)
#   5. Cookie   → ID Token gravado como HTTP-only (não acessível por JS)
#
# OWASP A01 — Broken Access Control (CWE-862):
# require_role() impede que usuários acessem recursos além do seu papel.
# =============================================================

import os
import time
import requests as http
from jose import jwt, JWTError
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app import models


# ─── Variáveis de ambiente ────────────────────────────────────

COGNITO_REGION           = os.getenv("COGNITO_REGION", "")
COGNITO_USER_POOL_ID     = os.getenv("COGNITO_USER_POOL_ID", "")
COGNITO_APP_CLIENT_ID    = os.getenv("COGNITO_APP_CLIENT_ID", "")
COGNITO_APP_CLIENT_SECRET = os.getenv("COGNITO_APP_CLIENT_SECRET", "")
COGNITO_HOSTED_UI_DOMAIN = os.getenv("COGNITO_HOSTED_UI_DOMAIN", "")
COGNITO_REDIRECT_URI     = os.getenv("COGNITO_REDIRECT_URI", "http://localhost:8000/callback")
COGNITO_LOGOUT_URI       = os.getenv("COGNITO_LOGOUT_URI", "http://localhost:8000")

# Issuer: identificador único do nosso User Pool — validado dentro do JWT
COGNITO_ISSUER   = f"https://cognito-idp.{COGNITO_REGION}.amazonaws.com/{COGNITO_USER_POOL_ID}"
COGNITO_JWKS_URL = f"{COGNITO_ISSUER}/.well-known/jwks.json"

# TEST_SECRET: chave simétrica (HS256) para testes locais (Fatia 6).
# Quando definida, o backend aceita tokens de teste sem precisar do Cognito.
TEST_SECRET = os.getenv("TEST_SECRET", "")


# ─── Cache do JWKS ────────────────────────────────────────────

# O JWKS contém as chaves públicas RSA do Cognito.
# Cacheamos por 1 hora: rotação de chaves é rara e evitamos latência
# em toda requisição autenticada.
_jwks_cache: dict = {}
_jwks_cache_ts: float = 0.0
_JWKS_TTL = 3600


def _obter_jwks() -> dict:
    """Baixa e cacheia o JWKS público do Cognito."""
    global _jwks_cache, _jwks_cache_ts
    if not _jwks_cache or (time.time() - _jwks_cache_ts) > _JWKS_TTL:
        resp = http.get(COGNITO_JWKS_URL, timeout=5)
        resp.raise_for_status()
        _jwks_cache = resp.json()
        _jwks_cache_ts = time.time()
    return _jwks_cache


# ─── Validação do JWT ─────────────────────────────────────────

def validar_token(token: str) -> dict:
    """
    Valida o ID Token e devolve as claims.

    Modo teste (TEST_SECRET definido): aceita tokens HS256 locais —
    usado em pytest sem precisar do Cognito real (Fatia 6).

    Modo produção: valida RS256 contra o JWKS do Cognito verificando:
    - Assinatura (chave pública identificada pelo 'kid' no header do JWT)
    - iss: token deve vir do nosso User Pool
    - aud: token deve ter sido emitido para este client_id (nossa app)
    - exp: token não pode estar expirado
    """
    if TEST_SECRET:
        try:
            return jwt.decode(token, TEST_SECRET, algorithms=["HS256"])
        except JWTError as exc:
            raise HTTPException(status_code=401, detail=f"Token de teste inválido: {exc}")

    try:
        jwks = _obter_jwks()
        # python-jose seleciona automaticamente a chave correta pelo 'kid'.
        # verify_at_hash=False: o at_hash vincula ID Token ao Access Token,
        # mas não passamos o access_token aqui — a segurança já está garantida
        # pela verificação de assinatura, iss, aud e exp.
        claims = jwt.decode(
            token,
            jwks,
            algorithms=["RS256"],
            audience=COGNITO_APP_CLIENT_ID,
            issuer=COGNITO_ISSUER,
            options={"verify_at_hash": False},
        )
        return claims
    except JWTError as exc:
        raise HTTPException(status_code=401, detail=f"Token inválido ou expirado: {exc}")


# ─── Sincronização do usuário local ───────────────────────────

def sincronizar_usuario(claims: dict, db: Session) -> models.Usuario:
    """
    Cria ou atualiza o Usuario local a partir das claims do JWT.
    Chamada no /callback (primeiro login) e em cada requisição autenticada
    para refletir eventuais mudanças de grupo feitas no console do Cognito.
    """
    sub   = claims["sub"]
    email = claims.get("email", f"{sub}@cognito")

    # A claim 'cognito:groups' lista os grupos do usuário no User Pool.
    # Mapeamos: grupo "admin" → role "admin"; qualquer outro → "autor".
    grupos = claims.get("cognito:groups", [])
    role   = "admin" if "admin" in grupos else "autor"

    usuario = db.query(models.Usuario).filter_by(cognito_sub=sub).first()
    if not usuario:
        usuario = models.Usuario(cognito_sub=sub, email=email, role=role)
        db.add(usuario)
        db.commit()
        db.refresh(usuario)
    elif usuario.role != role or usuario.email != email:
        usuario.role  = role
        usuario.email = email
        db.commit()

    return usuario


# ─── Dependência: usuário autenticado (obrigatório) ───────────

def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> models.Usuario:
    """
    Extrai o token do header Authorization (Bearer) ou do cookie HTTP-only,
    valida e retorna o Usuario correspondente.
    Lança 401 se o token estiver ausente, inválido ou expirado.
    """
    token: str | None = None

    # Prioridade 1: header Authorization: Bearer <token>
    # Usado por chamadas fetch/JS e pelo TestClient do pytest.
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:]

    # Prioridade 2: cookie HTTP-only gravado em /callback
    # Usado pela navegação normal do browser.
    if not token:
        token = request.cookies.get("id_token")

    if not token:
        raise HTTPException(status_code=401, detail="Não autenticado")

    claims = validar_token(token)
    return sincronizar_usuario(claims, db)


def get_current_user_opcional(
    request: Request,
    db: Session = Depends(get_db),
) -> "models.Usuario | None":
    """
    Variante não-obrigatória: retorna None em vez de 401.
    Usada em páginas públicas que adaptam a UI conforme o login.
    """
    try:
        return get_current_user(request, db)
    except HTTPException:
        return None


# ─── Dependência: verificação de papel (role) ─────────────────

def require_role(role: str):
    """
    Factory que devolve uma dependência FastAPI exigindo o papel especificado.
    Já pressupõe autenticação (get_current_user): retorna 403 (não 401) se
    o usuário estiver autenticado mas sem o papel correto.

    Uso: usuario: Usuario = Depends(require_role("admin"))
    """
    def _verificar(usuario: models.Usuario = Depends(get_current_user)) -> models.Usuario:
        if usuario.role != role:
            raise HTTPException(
                status_code=403,
                detail=f"Acesso negado: requer papel '{role}', você tem '{usuario.role}'",
            )
        return usuario
    return _verificar
