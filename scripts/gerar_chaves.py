#!/usr/bin/env python3
# =============================================================
# gerar_chaves.py — Gera o par RSA 2048 para criptografia híbrida.
#
# Execute UMA VEZ antes de subir a aplicação:
#   python scripts/gerar_chaves.py
#
# Mecanismo: OWASP A02 (Cryptographic Failures / CWE-311).
# A chave privada NUNCA vai ao Git (.gitignore já a exclui).
# A chave pública pode ser versionada — não contém segredos.
# =============================================================

import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

BASE_DIR     = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYS_DIR     = os.path.join(BASE_DIR, "keys")
PRIVATE_PATH = os.path.join(KEYS_DIR, "private.pem")
PUBLIC_PATH  = os.path.join(KEYS_DIR, "public.pem")


def gerar():
    if os.path.exists(PRIVATE_PATH):
        print(f"[AVISO] {PRIVATE_PATH} já existe — não sobrescrito.")
        print("        Apague manualmente se quiser gerar um novo par.")
        return

    os.makedirs(KEYS_DIR, exist_ok=True)

    # RSA 2048 bits: tamanho mínimo recomendado atualmente.
    # Expoente público 65537 é o padrão seguro (primo de Fermat F4).
    chave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # Salva a chave privada sem senha (simplifica o demo).
    # Em produção: use encryption_algorithm=BestAvailableEncryption(senha).
    with open(PRIVATE_PATH, "wb") as f:
        f.write(chave_privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))

    # Chave pública no formato SubjectPublicKeyInfo (SPKI) —
    # é o formato que o Web Crypto API espera para importar com "spki".
    with open(PUBLIC_PATH, "wb") as f:
        f.write(chave_privada.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    print(f"[OK] Par RSA 2048 gerado em: {KEYS_DIR}")
    print(f"     private.pem → NÃO commitar (está no .gitignore)")
    print(f"     public.pem  → pode ser versionada")


if __name__ == "__main__":
    gerar()
