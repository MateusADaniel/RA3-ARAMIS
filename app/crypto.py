# =============================================================
# crypto.py — Criptografia híbrida RSA-OAEP + AES-GCM (backend).
#
# Mecanismo: OWASP A02 — Cryptographic Failures (CWE-311, CWE-327).
# Mitigação: o telefone nunca é armazenado nem trafega em claro.
#
# Por que HÍBRIDO?
#   RSA-OAEP não cifra dados longos — tem limite de tamanho.
#   AES-GCM é eficiente para qualquer tamanho, mas precisa de
#   chave compartilhada. Solução: o frontend gera uma chave AES
#   descartável ("de sessão"), cifra o dado com AES-GCM, e cifra
#   a chave AES com a RSA pública do backend. O backend usa a
#   RSA privada para abrir a chave AES e então decifrar o dado.
#
# Parâmetros escolhidos:
#   RSA-OAEP  SHA-256 + MGF1(SHA-256) — mesmo nos dois lados (JS ↔ Python)
#   AES-GCM   256 bits, IV 12 bytes — tag de 16 bytes inclusa no ciphertext
# =============================================================

import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64

# Localiza a pasta keys/ em relação a este arquivo:
# /app/app/crypto.py → /app/app → /app → /app/keys
_KEYS_DIR     = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "keys")
_PRIVATE_PATH = os.path.join(_KEYS_DIR, "private.pem")
_PUBLIC_PATH  = os.path.join(_KEYS_DIR, "public.pem")


# ─── Geração automática de chaves (se não existirem) ──────────

def garantir_chaves() -> None:
    """
    Gera o par RSA automaticamente na primeira execução.
    Chamada no startup da aplicação (lifespan em main.py).
    Não sobrescreve chaves existentes.
    """
    if os.path.exists(_PRIVATE_PATH):
        return

    os.makedirs(_KEYS_DIR, exist_ok=True)
    chave_privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    with open(_PRIVATE_PATH, "wb") as f:
        f.write(chave_privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    with open(_PUBLIC_PATH, "wb") as f:
        f.write(chave_privada.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))


# ─── Carregamento de chaves ───────────────────────────────────

def carregar_chave_publica_pem() -> str:
    """Retorna o PEM da chave pública (enviado ao frontend via GET /crypto/public-key)."""
    with open(_PUBLIC_PATH, "r") as f:
        return f.read()


def _carregar_chave_privada():
    """Carrega a RSA privada do disco. Chamada apenas no momento da decifração."""
    with open(_PRIVATE_PATH, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


# ─── Decifração ───────────────────────────────────────────────

def abrir_chave_sessao(chave_sessao_cifrada_b64: str) -> bytes:
    """
    Decifra a chave AES de sessão usando a RSA privada (RSA-OAEP SHA-256).

    No frontend (Web Crypto), a chave AES foi cifrada com:
        crypto.subtle.encrypt({ name: 'RSA-OAEP' }, chaveRSA, chaveAESBruta)
    RSA-OAEP usa SHA-256 como hash e MGF1(SHA-256) como função de máscara —
    os mesmos parâmetros são espelhados aqui.
    """
    chave_privada = _carregar_chave_privada()
    chave_cifrada = base64.b64decode(chave_sessao_cifrada_b64)

    return chave_privada.decrypt(
        chave_cifrada,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decifrar_dado(dado_cifrado_b64: str, chave_aes: bytes, iv_b64: str) -> str:
    """
    Decifra o dado (telefone) com AES-GCM.

    O Web Crypto API concatena a tag de autenticação (16 bytes) ao final
    do ciphertext — AESGCM.decrypt() da biblioteca cryptography espera
    exatamente esse formato (ciphertext || tag), então não há conversão extra.

    A tag garante INTEGRIDADE: se qualquer byte do dado cifrado for alterado
    em trânsito ou no banco, AESGCM lança InvalidTag antes de retornar dados.
    """
    dado_cifrado = base64.b64decode(dado_cifrado_b64)
    iv           = base64.b64decode(iv_b64)

    aesgcm = AESGCM(chave_aes)
    # decrypt(nonce, ciphertext_com_tag, aad=None)
    return aesgcm.decrypt(iv, dado_cifrado, None).decode("utf-8")


def decifrar_telefone_usuario(usuario) -> str:
    """Conveniência: abre a chave de sessão e decifra o telefone de um Usuario."""
    chave_aes = abrir_chave_sessao(usuario.chave_sessao_cifrada)
    return decifrar_dado(usuario.telefone_cifrado, chave_aes, usuario.iv)
