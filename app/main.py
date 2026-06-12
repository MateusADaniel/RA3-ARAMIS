# =============================================================
# main.py — Ponto de entrada: rotas, templates e inicialização.
#
# Mecanismos de segurança implementados (OWASP Top 10):
#
#   A01 — Broken Access Control (CWE-862)
#     require_role("admin") bloqueia rotas administrativas para não-admins.
#     Verificação de propriedade (post.autor_id == usuario.id) impede que um
#     usuário apague conteúdo de outro. autor_id sempre vem do token, nunca
#     do corpo da requisição — impossível forjar autoria.
#
#   A03 — Injection (CWE-89)
#     Campos de formulário passam por Form() com min_length/max_length antes
#     de chegar ao ORM. Strip adicional rejeita strings só com espaços.
#     O ORM (SQLAlchemy) usa queries parametrizadas — nenhuma concatenação SQL.
#
#   A02 — Cryptographic Failures (CWE-311)
#     Telefone armazenado cifrado via RSA-OAEP + AES-GCM; detalhes em crypto.py.
#     Cookie com o JWT é HTTP-only e SameSite=lax.
#
#   A04 — Insecure Design (CWE-770) — Rate Limiting
#     slowapi limita /posts a 5 req/min e /comentarios a 10 req/min por IP.
#     Exceder o limite retorna HTTP 429 Too Many Requests automaticamente.
#
# Fluxo de autenticação (Fatia 3):
#   /login    → redireciona para Hosted UI do Cognito (response_type=code)
#   /callback → troca code por tokens (client_id + client_secret) → cookie
#   Rotas     → get_current_user lê o cookie, valida JWT contra JWKS
#   /logout   → apaga cookie + invalida sessão SSO no Cognito
# =============================================================

from contextlib import asynccontextmanager
from urllib.parse import urlencode
import requests as http

from fastapi import FastAPI, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

# A04 / CWE-770: slowapi integra rate limiting ao FastAPI sem middleware extra
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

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

# A04: o Limiter usa o IP remoto como chave — cada endereço tem cota independente.
# Em produção atrás de proxy, configure FORWARDED_ALLOW_IPS no uvicorn para
# que get_remote_address leia o IP real do header X-Forwarded-For.
limiter = Limiter(key_func=get_remote_address)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Gera o par RSA automaticamente se ainda não existir (Fatia 4)
    crypto.garantir_chaves()
    # Cria tabelas no banco ao iniciar (idempotente: não recria existentes)
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="Blog Seguro — RA3-ARAMIS",
    description="Projeto acadêmico de blog com mecanismos OWASP Top 10.",
    version="0.5.0",
    lifespan=lifespan,
)

# Registra o limitador no estado da app para que o middleware o encontre
app.state.limiter = limiter
# Converte RateLimitExceeded em HTTP 429 com cabeçalho Retry-After
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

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
    O Cognito autentica o usuário e devolve um código de autorização
    de uso único para /callback.
    """
    params = urlencode({
        "client_id":     COGNITO_APP_CLIENT_ID,
        "response_type": "code",               # Authorization Code (não Implicit)
        "scope":         "openid email profile",
        "redirect_uri":  COGNITO_REDIRECT_URI,
    })
    return RedirectResponse(url=f"{COGNITO_HOSTED_UI_DOMAIN}/oauth2/authorize?{params}")


@app.get("/callback")
def callback(request: Request, db: Session = Depends(get_db)):
    """
    Passo 3: recebe o código, troca por tokens e grava o ID Token em cookie.

    A troca usa client_id + client_secret → o servidor Cognito confirma que a
    requisição veio de um cliente confiável. O código é inválido após o primeiro
    uso — não pode ser reutilizado (proteção contra replay).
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

    claims = validar_token(id_token)
    sincronizar_usuario(claims, db)

    # A02: cookie HTTP-only → JS não acessa document.cookie (mitiga XSS)
    # SameSite=lax → não enviado em requisições cross-site (mitiga CSRF)
    # secure=True  → descomentar em produção (exige HTTPS)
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
    O Cognito encerra a sessão SSO — o usuário precisará fazer login novamente.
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
@limiter.limit("5/minute")   # A04 / CWE-770: máx 5 criações de post por minuto por IP → 429
def criar_post(
    request:  Request,        # obrigatório: slowapi extrai o IP daqui para contagem
    # A03 / CWE-89: Form() com limites rejeita payloads fora do intervalo com HTTP 422
    titulo:   str = Form(..., min_length=1, max_length=255),
    conteudo: str = Form(..., min_length=1, max_length=50_000),
    db:       Session = Depends(get_db),
    usuario:  models.Usuario = Depends(get_current_user),  # 401 se não autenticado
):
    # A03: strip adicional rejeita strings compostas só de espaços,
    # que passariam min_length=1 mas não representam conteúdo válido
    titulo   = titulo.strip()
    conteudo = conteudo.strip()
    if not titulo or not conteudo:
        raise HTTPException(status_code=422, detail="Título e conteúdo não podem ser vazios")

    # A01 / CWE-862: autor_id vem do token JWT (usuario.id), nunca do formulário.
    # Impossível criar post fingindo ser outro usuário manipulando o body.
    post = models.Post(titulo=titulo, conteudo=conteudo, autor_id=usuario.id)
    db.add(post)
    db.commit()
    return RedirectResponse(url="/", status_code=303)


@app.delete("/posts/{post_id}")
def apagar_post(
    post_id: int,
    db:      Session = Depends(get_db),
    usuario: models.Usuario = Depends(get_current_user),   # 401 sem token
):
    post = db.query(models.Post).filter(models.Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Post não encontrado")

    # A01 / CWE-862: verificação de propriedade.
    # Regra: só o autor do post OU um admin podem apagá-lo.
    # Qualquer outro usuário autenticado recebe 403 (não 401 — ele está autenticado,
    # apenas não tem permissão sobre ESTE recurso).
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
@limiter.limit("10/minute")  # A04 / CWE-770: máx 10 comentários por minuto por IP → 429
def criar_comentario(
    request: Request,         # obrigatório: slowapi extrai o IP daqui para contagem
    post_id: int,
    # A03 / CWE-89: limite de 5 000 chars bloqueia comentários absurdamente longos
    texto:   str = Form(..., min_length=1, max_length=5_000),
    db:      Session = Depends(get_db),
    usuario: models.Usuario = Depends(get_current_user),   # 401 sem token
):
    # A03: strip rejeita comentários formados só por espaços/quebras de linha
    texto = texto.strip()
    if not texto:
        raise HTTPException(status_code=422, detail="O comentário não pode ser vazio")

    post = db.query(models.Post).filter(models.Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Post não encontrado")

    # A01 / CWE-862: autor_id extraído do token — impede impersonação
    db.add(models.Comentario(texto=texto, post_id=post_id, autor_id=usuario.id))
    db.commit()
    return RedirectResponse(url=f"/posts/{post_id}", status_code=303)


@app.delete("/comentarios/{comentario_id}")
def apagar_comentario(
    comentario_id: int,
    db:            Session = Depends(get_db),
    usuario:       models.Usuario = Depends(get_current_user),  # 401 sem token
):
    comentario = db.query(models.Comentario).filter(
        models.Comentario.id == comentario_id
    ).first()
    if not comentario:
        raise HTTPException(status_code=404, detail="Comentário não encontrado")

    # A01 / CWE-862: só o autor do comentário OU um admin podem apagá-lo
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
    O frontend importa essa chave via Web Crypto API (formato SPKI) e a usa
    para cifrar a chave AES de sessão (RSA-OAEP). Rota pública — a chave
    pública não é segredo; o segredo é a chave PRIVADA, que fica só no backend.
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
    payload: TelefoneCifrado,              # A03: Pydantic valida tamanhos dos campos
    db:      Session = Depends(get_db),
    usuario: models.Usuario = Depends(get_current_user),  # 401 sem token
):
    """
    Recebe {dado_cifrado, chave_sessao_cifrada, iv} em base64 e persiste
    SOMENTE os valores cifrados. O telefone em claro nunca chega ao backend.

    A01: o registro atualizado é sempre o do próprio usuário autenticado —
    não é possível salvar no perfil de outro usuário passando um id externo.

    A02 / CWE-311: apenas dados cifrados entram no banco; um SELECT direto
    mostrará strings base64 ilegíveis.
    """
    usuario.telefone_cifrado     = payload.dado_cifrado
    usuario.chave_sessao_cifrada = payload.chave_sessao_cifrada
    usuario.iv                   = payload.iv
    db.commit()
    return {"ok": True}


@app.get("/perfil/telefone")
def obter_telefone(
    usuario: models.Usuario = Depends(get_current_user),  # 401 sem token
):
    """
    Decifra o telefone com RSA privada + AES-GCM e retorna em claro
    SOMENTE para o próprio usuário autenticado (get_current_user garante isso).
    O valor no banco permanece cifrado — ilegível a qualquer SELECT direto.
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
    request:       Request,
    db:            Session = Depends(get_db),
    # A01 / CWE-862: require_role("admin") → 401 sem token, 403 se role != admin
    usuario_atual: models.Usuario = Depends(require_role("admin")),
):
    """
    Exclusiva para admin — demonstra OWASP A01 (Broken Access Control).
    Teste: chamar com token de 'autor' deve retornar 403.
    """
    usuarios = db.query(models.Usuario).order_by(models.Usuario.id).all()
    return templates.TemplateResponse(
        "admin_usuarios.html",
        {"request": request, "usuarios": usuarios, "usuario_atual": usuario_atual},
    )
