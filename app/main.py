# =============================================================
# main.py — Ponto de entrada: rotas, templates e inicialização.
#
# Fatia 3 (IAM/Cognito): Authorization Code Flow com cliente confidencial.
# Fatia 4 (Criptografia): perfil com telefone cifrado (RSA-OAEP + AES-GCM).
#
# Fluxo de autenticação:
#   /login    → redireciona para Hosted UI do Cognito (response_type=code)
#   /callback → troca code por tokens (client_id + client_secret) → cookie
#   Rotas     → get_current_user lê o cookie, valida JWT contra JWKS
#   /logout   → apaga cookie + invalida sessão SSO no Cognito
#
# Controle de acesso:
#   - Sem token válido → 401
#   - Token válido mas role errado → 403
#   - GET /admin/usuarios → somente admin
#   - DELETE /posts/{id} → somente autor do post ou admin
# =============================================================

from contextlib import asynccontextmanager
from urllib.parse import urlencode
import requests as http

from fastapi import FastAPI, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database import engine, get_db, verificar_conexao, Base
from app import models, crypto
from app.schemas import TelefoneCifrado
from app.auth import (
    COGNITO_APP_CLIENT_ID,
    COGNITO_APP_CLIENT_SECRET,
    COGNITO_HOSTED_UI_DOMAIN,
    COGNITO_REDIRECT_URI,
    COGNITO_LOGOUT_URI,
    validar_token,
    sincronizar_usuario,
    get_current_user,
    get_current_user_opcional,
    require_role,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Gera o par RSA automaticamente se ainda não existir
    crypto.garantir_chaves()
    # Cria tabelas no banco ao iniciar (idempotente: não recria existentes)
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="Blog Seguro — RA3-ARAMIS",
    description="Projeto acadêmico de blog com mecanismos OWASP Top 10.",
    version="0.3.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


# ─── Health-check ─────────────────────────────────────────────

@app.get("/health")
def health():
    banco_ok = verificar_conexao()
    return {"status": "ok", "banco": "conectado" if banco_ok else "erro"}


# ─── Autenticação — Cognito Authorization Code Flow ───────────

@app.get("/login")
def login():
    """
    Passo 1: redireciona o browser para a Hosted UI do Cognito.
    O Cognito autentica o usuário (login/cadastro) e devolve um
    código de autorização de uso único para /callback.
    """
    params = urlencode({
        "client_id":    COGNITO_APP_CLIENT_ID,
        "response_type": "code",               # Authorization Code (não Implicit)
        "scope":        "openid email profile",
        "redirect_uri": COGNITO_REDIRECT_URI,
    })
    return RedirectResponse(url=f"{COGNITO_HOSTED_UI_DOMAIN}/oauth2/authorize?{params}")


@app.get("/callback")
def callback(request: Request, db: Session = Depends(get_db)):
    """
    Passo 3: recebe o código, troca por tokens e grava o ID Token em cookie.

    A troca usa client_id + client_secret → o servidor Cognito sabe que a
    requisição veio de um cliente confiável (não de JS no browser).
    O código é inválido após o primeiro uso — não pode ser reutilizado.
    """
    code  = request.query_params.get("code")
    error = request.query_params.get("error")

    if error:
        return templates.TemplateResponse(
            "erro.html",
            {"request": request, "mensagem": f"Login cancelado: {error}"},
        )
    if not code:
        raise HTTPException(status_code=400, detail="Código de autorização não recebido")

    # Troca o código por ID Token + Access Token + Refresh Token
    resp = http.post(
        f"{COGNITO_HOSTED_UI_DOMAIN}/oauth2/token",
        data={
            "grant_type":    "authorization_code",
            "client_id":     COGNITO_APP_CLIENT_ID,
            "client_secret": COGNITO_APP_CLIENT_SECRET,
            "code":          code,
            "redirect_uri":  COGNITO_REDIRECT_URI,
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=10,
    )
    if not resp.ok:
        raise HTTPException(
            status_code=502,
            detail=f"Cognito recusou a troca de tokens: {resp.text}",
        )

    tokens   = resp.json()
    id_token = tokens.get("id_token")
    if not id_token:
        raise HTTPException(status_code=502, detail="ID Token ausente na resposta do Cognito")

    # Valida o ID Token (assinatura, iss, aud, exp) e sincroniza o usuário local
    claims = validar_token(id_token)
    sincronizar_usuario(claims, db)

    # Grava o token em cookie HTTP-only:
    #   httponly=True  → JS não acessa document.cookie (mitiga XSS)
    #   samesite="lax" → não enviado em requisições cross-site (mitiga CSRF)
    #   secure=True    → descomentar em produção (HTTPS obrigatório)
    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(
        key="id_token",
        value=id_token,
        httponly=True,
        samesite="lax",
        max_age=3600,
        # secure=True,
    )
    return response


@app.get("/logout")
def logout():
    """
    Apaga o cookie local e redireciona ao endpoint de logout do Cognito.
    O Cognito encerra a sessão SSO — o usuário precisará logar novamente.
    """
    params = urlencode({
        "client_id":  COGNITO_APP_CLIENT_ID,
        "logout_uri": COGNITO_LOGOUT_URI,
    })
    response = RedirectResponse(
        url=f"{COGNITO_HOSTED_UI_DOMAIN}/logout?{params}", status_code=303
    )
    response.delete_cookie("id_token")
    return response


# ─── Páginas HTML ─────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
def index(
    request: Request,
    db: Session = Depends(get_db),
    usuario_atual: models.Usuario | None = Depends(get_current_user_opcional),
):
    posts = db.query(models.Post).order_by(models.Post.criado_em.desc()).all()
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "posts": posts, "usuario_atual": usuario_atual},
    )


@app.get("/posts/novo", response_class=HTMLResponse)
def form_novo_post(
    request: Request,
    usuario_atual: models.Usuario | None = Depends(get_current_user_opcional),
):
    # Redireciona para /login se não estiver autenticado
    if not usuario_atual:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(
        "criar_post.html", {"request": request, "usuario_atual": usuario_atual}
    )


@app.get("/posts/{post_id}", response_class=HTMLResponse)
def ver_post(
    post_id: int,
    request: Request,
    db: Session = Depends(get_db),
    usuario_atual: models.Usuario | None = Depends(get_current_user_opcional),
):
    post = db.query(models.Post).filter(models.Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Post não encontrado")
    return templates.TemplateResponse(
        "post.html",
        {"request": request, "post": post, "usuario_atual": usuario_atual},
    )


# ─── CRUD de Post ─────────────────────────────────────────────

@app.post("/posts")
def criar_post(
    titulo:   str = Form(...),
    conteudo: str = Form(...),
    db:       Session = Depends(get_db),
    usuario:  models.Usuario = Depends(get_current_user),  # 401 se não autenticado
):
    post = models.Post(titulo=titulo, conteudo=conteudo, autor_id=usuario.id)
    db.add(post)
    db.commit()
    return RedirectResponse(url="/", status_code=303)


@app.delete("/posts/{post_id}")
def apagar_post(
    post_id: int,
    db:      Session = Depends(get_db),
    usuario: models.Usuario = Depends(get_current_user),
):
    post = db.query(models.Post).filter(models.Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Post não encontrado")
    # Controle de acesso: somente o autor ou admin pode apagar
    if usuario.role != "admin" and post.autor_id != usuario.id:
        raise HTTPException(
            status_code=403,
            detail="Você não tem permissão para apagar o post de outro autor",
        )
    db.delete(post)
    db.commit()
    return {"ok": True}


# ─── CRUD de Comentário ───────────────────────────────────────

@app.post("/posts/{post_id}/comentarios")
def criar_comentario(
    post_id: int,
    texto:   str = Form(...),
    db:      Session = Depends(get_db),
    usuario: models.Usuario = Depends(get_current_user),
):
    post = db.query(models.Post).filter(models.Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Post não encontrado")
    db.add(models.Comentario(texto=texto, post_id=post_id, autor_id=usuario.id))
    db.commit()
    return RedirectResponse(url=f"/posts/{post_id}", status_code=303)


@app.delete("/comentarios/{comentario_id}")
def apagar_comentario(
    comentario_id: int,
    db:            Session = Depends(get_db),
    usuario:       models.Usuario = Depends(get_current_user),
):
    comentario = db.query(models.Comentario).filter(
        models.Comentario.id == comentario_id
    ).first()
    if not comentario:
        raise HTTPException(status_code=404, detail="Comentário não encontrado")
    if usuario.role != "admin" and comentario.autor_id != usuario.id:
        raise HTTPException(
            status_code=403,
            detail="Você não tem permissão para apagar o comentário de outro usuário",
        )
    db.delete(comentario)
    db.commit()
    return {"ok": True}


# ─── Criptografia — chave pública e perfil ────────────────────

@app.get("/crypto/public-key", response_class=PlainTextResponse)
def obter_chave_publica():
    """
    Devolve a chave RSA pública em PEM para o frontend.
    O frontend importa essa chave com Web Crypto (formato SPKI)
    e a usa para proteger a chave AES de sessão via RSA-OAEP.
    Rota pública: a chave pública não é segredo.
    """
    return crypto.carregar_chave_publica_pem()


@app.get("/perfil", response_class=HTMLResponse)
def perfil_pagina(
    request: Request,
    usuario_atual: models.Usuario | None = Depends(get_current_user_opcional),
):
    if not usuario_atual:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(
        "perfil.html", {"request": request, "usuario_atual": usuario_atual}
    )


@app.post("/perfil/telefone")
def salvar_telefone(
    payload: TelefoneCifrado,
    db:      Session = Depends(get_db),
    usuario: models.Usuario = Depends(get_current_user),
):
    """
    Recebe { dado_cifrado, chave_sessao_cifrada, iv } em base64 e persiste
    APENAS os valores cifrados. O telefone em claro nunca chega ao backend.
    """
    usuario.telefone_cifrado     = payload.dado_cifrado
    usuario.chave_sessao_cifrada = payload.chave_sessao_cifrada
    usuario.iv                   = payload.iv
    db.commit()
    return {"ok": True}


@app.get("/perfil/telefone")
def obter_telefone(
    usuario: models.Usuario = Depends(get_current_user),
):
    """
    Decifra o telefone com a RSA privada + AES-GCM e retorna em claro
    SOMENTE para o próprio usuário autenticado.
    O valor cifrado no banco continua ilegível a qualquer SELECT direto.
    """
    if not usuario.telefone_cifrado:
        return {"telefone": None}
    try:
        telefone = crypto.decifrar_telefone_usuario(usuario)
        return {"telefone": telefone}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Erro ao decifrar telefone: {exc}")


# ─── Rota de administração ────────────────────────────────────

@app.get("/admin/usuarios", response_class=HTMLResponse)
def listar_usuarios(
    request:      Request,
    db:           Session = Depends(get_db),
    usuario_atual: models.Usuario = Depends(require_role("admin")),  # 401/403
):
    """
    Exclusiva para admin.
    Sem token → 401 (get_current_user dentro de require_role).
    Com token mas role != "admin" → 403.
    """
    usuarios = db.query(models.Usuario).order_by(models.Usuario.id).all()
    return templates.TemplateResponse(
        "admin_usuarios.html",
        {"request": request, "usuarios": usuarios, "usuario_atual": usuario_atual},
    )
