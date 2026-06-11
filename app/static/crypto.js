// =============================================================
// crypto.js — Criptografia híbrida no navegador (Web Crypto API).
//
// Mecanismo: OWASP A02 (Cryptographic Failures).
// O telefone é cifrado AQUI, no browser, antes de sair pela rede.
// O backend NUNCA vê o valor em claro — só recebe base64 cifrado.
//
// Fluxo de cifração (salvarTelefone):
//   1. Busca chave pública RSA do backend (GET /crypto/public-key)
//   2. Gera chave AES-GCM 256 bits de uso único ("chave de sessão")
//   3. Gera IV aleatório de 12 bytes para AES-GCM
//   4. Cifra o telefone com AES-GCM  → dado_cifrado (com tag 16 bytes)
//   5. Exporta a chave AES bruta e cifra com RSA-OAEP SHA-256
//   6. Envia { dado_cifrado, chave_sessao_cifrada, iv } em base64
//
// Interoperabilidade Python ↔ JS:
//   RSA-OAEP: hash=SHA-256, mgf=MGF1(SHA-256) — mesmo em ambos os lados
//   AES-GCM:  IV 12 bytes; tag 16 bytes concatenada ao final do ciphertext
// =============================================================

// ─── Utilitários base64 ──────────────────────────────────────

function bufferParaBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
}

function base64ParaBuffer(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
}

// ─── Importação da chave pública RSA ─────────────────────────

async function importarChavePublicaRSA(pem) {
    // Remove cabeçalho/rodapé PEM e decodifica base64 → DER (SubjectPublicKeyInfo)
    const b64 = pem
        .replace(/-----BEGIN PUBLIC KEY-----/, '')
        .replace(/-----END PUBLIC KEY-----/, '')
        .replace(/\s/g, '');
    const der = base64ParaBuffer(b64);

    // Web Crypto espera formato "spki" (SubjectPublicKeyInfo) para chaves públicas RSA
    return crypto.subtle.importKey(
        'spki',
        der,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,        // não exportável
        ['encrypt']
    );
}

// ─── Cifração e envio do telefone ─────────────────────────────

async function salvarTelefone() {
    const telefone = document.getElementById('telefone').value.trim();
    if (!telefone) { alert('Informe o telefone.'); return; }

    const statusEl = document.getElementById('status');
    statusEl.textContent = 'Cifrando…';

    try {
        // Passo 1: busca a chave pública RSA do backend
        const respPub = await fetch('/crypto/public-key', { credentials: 'include' });
        const pem = await respPub.text();
        const chaveRSA = await importarChavePublicaRSA(pem);

        // Passo 2: gera chave AES-GCM 256 bits descartável (chave de sessão)
        const chaveAES = await crypto.subtle.generateKey(
            { name: 'AES-GCM', length: 256 },
            true,           // precisa ser exportável para cifrar com RSA
            ['encrypt']
        );

        // Passo 3: IV aleatório de 12 bytes (recomendado para AES-GCM)
        const iv = crypto.getRandomValues(new Uint8Array(12));

        // Passo 4: cifra o telefone com AES-GCM
        // O Web Crypto anexa automaticamente a tag de 16 bytes ao final
        const dadoCifrado = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            chaveAES,
            new TextEncoder().encode(telefone)
        );

        // Passo 5: exporta a chave AES bruta e cifra com RSA-OAEP
        const chaveAESBruta = await crypto.subtle.exportKey('raw', chaveAES);
        const chaveSessaoCifrada = await crypto.subtle.encrypt(
            { name: 'RSA-OAEP' },   // hash SHA-256 já definido no importKey
            chaveRSA,
            chaveAESBruta
        );

        // Passo 6: envia tudo em base64 para o backend
        const resp = await fetch('/perfil/telefone', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'include',
            body: JSON.stringify({
                dado_cifrado:         bufferParaBase64(dadoCifrado),
                chave_sessao_cifrada: bufferParaBase64(chaveSessaoCifrada),
                iv:                   bufferParaBase64(iv),
            }),
        });

        if (resp.ok) {
            statusEl.textContent = '✓ Telefone salvo com segurança.';
            document.getElementById('telefone').value = '';
            carregarTelefone();
        } else if (resp.status === 401) {
            window.location.href = '/login';
        } else {
            const err = await resp.json().catch(() => ({}));
            statusEl.textContent = 'Erro: ' + (err.detail || resp.status);
        }
    } catch (e) {
        statusEl.textContent = 'Erro de criptografia: ' + e.message;
        console.error(e);
    }
}

// ─── Exibição do telefone atual ───────────────────────────────

async function carregarTelefone() {
    const el = document.getElementById('telefone-atual');
    if (!el) return;

    try {
        const resp = await fetch('/perfil/telefone', { credentials: 'include' });
        if (resp.ok) {
            const data = await resp.json();
            el.textContent = data.telefone ?? '(não cadastrado)';
        } else {
            el.textContent = '(erro ao carregar)';
        }
    } catch {
        el.textContent = '(erro de rede)';
    }
}

document.addEventListener('DOMContentLoaded', carregarTelefone);
