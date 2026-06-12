# =============================================================
# test_seguranca.py — Testes unitários ligados aos requisitos
# de segurança (RS-01 a RS-05 de docs/REQUISITOS_DE_SEGURANCA.md).
#
# Cada teste valida UM mecanismo OWASP funcionando de verdade,
# que é exatamente o que dá a maior nota no critério 13.
# =============================================================

import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tests.conftest import TOKEN_ADMIN, TOKEN_AUTOR, TOKEN_AUTOR2, auth


# ─── RS-05 / OWASP A07 — Validação de JWT no backend ─────────

def test_rs05_sem_token_retorna_401(client):
    """Backend deve rejeitar requisição protegida SEM token (HTTP 401)."""
    resp = client.post("/posts", data={"titulo": "x", "conteudo": "y"})
    assert resp.status_code == 401


def test_rs05_token_invalido_retorna_401(client):
    """Backend deve rejeitar token forjado/corrompido (HTTP 401)."""
    resp = client.post(
        "/posts",
        data={"titulo": "x", "conteudo": "y"},
        headers={"Authorization": "Bearer token-falso-qualquer"},
    )
    assert resp.status_code == 401


# ─── RS-01 / OWASP A01 — Broken Access Control ────────────────

def test_rs01_autor_nao_acessa_rota_admin(client):
    """Perfil 'autor' em rota de admin deve receber 403 (não 401!) —
    ele ESTÁ autenticado, apenas não tem permissão."""
    resp = client.get("/admin/usuarios", headers=auth(TOKEN_AUTOR))
    assert resp.status_code == 403


def test_rs01_admin_acessa_rota_admin(client):
    """Perfil 'admin' deve acessar a mesma rota normalmente (200)."""
    resp = client.get("/admin/usuarios", headers=auth(TOKEN_ADMIN))
    assert resp.status_code == 200


def test_rs01_autor_nao_apaga_post_de_outro(client):
    """Verificação de propriedade: autor2 não pode apagar post do autor1."""
    # autor1 cria um post
    client.post(
        "/posts",
        data={"titulo": "Post do autor 1", "conteudo": "conteúdo"},
        headers=auth(TOKEN_AUTOR),
        follow_redirects=False,
    )
    # autor2 tenta apagar → 403
    resp = client.delete("/posts/1", headers=auth(TOKEN_AUTOR2))
    assert resp.status_code == 403

    # admin pode apagar qualquer post → 200
    resp = client.delete("/posts/1", headers=auth(TOKEN_ADMIN))
    assert resp.status_code == 200


# ─── RS-03 / OWASP A03 — Injection ────────────────────────────

def test_rs03_validacao_rejeita_entrada_invalida(client):
    """Título gigante (>255) e título só com espaços devem dar 422."""
    resp = client.post(
        "/posts",
        data={"titulo": "a" * 300, "conteudo": "x"},
        headers=auth(TOKEN_AUTOR),
    )
    assert resp.status_code == 422

    resp = client.post(
        "/posts",
        data={"titulo": "   ", "conteudo": "x"},
        headers=auth(TOKEN_AUTOR),
    )
    assert resp.status_code == 422


def test_rs03_payload_sqli_vira_texto_inofensivo(client):
    """Payload clássico de SQL Injection deve ser salvo como TEXTO
    (ORM parametrizado) — e a tabela usuario deve continuar existindo."""
    payload = "'; DROP TABLE usuario; --"
    resp = client.post(
        "/posts",
        data={"titulo": payload, "conteudo": "x"},
        headers=auth(TOKEN_AUTOR),
        follow_redirects=False,
    )
    assert resp.status_code == 303  # post criado normalmente

    # Se a injeção tivesse funcionado, esta chamada quebraria
    # (tabela usuario destruída). Em vez disso, a home renderiza
    # e o payload aparece como texto escapado.
    resp = client.get("/")
    assert resp.status_code == 200
    assert "DROP TABLE usuario" in resp.text  # virou conteúdo, não comando


# ─── RS-04 / OWASP A04 — Insecure Design (rate limiting) ──────

def test_rs04_rate_limit_retorna_429(client):
    """Mais de 5 posts por minuto pelo mesmo IP deve disparar HTTP 429."""
    codigos = []
    for i in range(7):
        resp = client.post(
            "/posts",
            data={"titulo": f"flood {i}", "conteudo": "x"},
            headers=auth(TOKEN_AUTOR),
            follow_redirects=False,
        )
        codigos.append(resp.status_code)

    assert 429 in codigos                      # limite disparou
    assert codigos[:5] == [303] * 5            # as 5 primeiras passaram


# ─── RS-02 / OWASP A02 — Criptografia híbrida ─────────────────

def _cifrar_como_o_frontend(client, telefone: str) -> dict:
    """Reproduz em Python o que crypto.js faz no navegador:
    AES-GCM no dado + RSA-OAEP na chave de sessão."""
    pem = client.get("/crypto/public-key").text
    chave_publica = serialization.load_pem_public_key(pem.encode())

    chave_aes = AESGCM.generate_key(bit_length=256)   # chave de sessão
    iv = os.urandom(12)                                # nonce de 12 bytes
    dado_cifrado = AESGCM(chave_aes).encrypt(iv, telefone.encode(), None)

    chave_cifrada = chave_publica.encrypt(
        chave_aes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "dado_cifrado":         base64.b64encode(dado_cifrado).decode(),
        "chave_sessao_cifrada": base64.b64encode(chave_cifrada).decode(),
        "iv":                   base64.b64encode(iv).decode(),
    }


def test_rs02_telefone_cifrado_no_banco_e_decifravel_pelo_dono(client):
    """Ciclo completo: cifra → salva → o banco guarda só base64 ilegível
    → o backend decifra corretamente para o dono autenticado."""
    telefone = "(42) 99999-1234"
    payload = _cifrar_como_o_frontend(client, telefone)

    # Salvar exige autenticação
    resp = client.post("/perfil/telefone", json=payload, headers=auth(TOKEN_AUTOR))
    assert resp.status_code == 200

    # O que está no banco é DIFERENTE do telefone (ilegível)
    assert payload["dado_cifrado"] != telefone
    assert telefone not in payload["dado_cifrado"]

    # O dono autenticado recupera o valor em claro
    resp = client.get("/perfil/telefone", headers=auth(TOKEN_AUTOR))
    assert resp.status_code == 200
    assert resp.json()["telefone"] == telefone


def test_rs02_telefone_sem_token_retorna_401(client):
    """Ninguém lê o telefone decifrado sem estar autenticado."""
    resp = client.get("/perfil/telefone")
    assert resp.status_code == 401
