# RA3-ARAMIS — Blog Seguro

## 📄 Documentação

Os PDFs da entrega estão na pasta [`pdf/`](pdf/):

| Arquivo | Conteúdo |
|---|---|
| `Requisitos_Implementados_RA3.pdf` | Resumo objetivo de **todos os requisitos implementados** no software |
| `Documentação dos Requisitos de segurança.pdf` | Documentação completa: requisitos × OWASP × CWE × CVE, mitigações, **DFD e tabela STRIDE** do fluxo de criptografia híbrida |

## 🚀 Como rodar a aplicação

Pré-requisitos: Docker instalado e um arquivo `.env` na raiz do projeto com as
credenciais do Cognito (use o `.env` fornecido pelo grupo — **ele não vai para o
repositório por segurança**).

```bash
docker compose up --build
```

## 🧪 Como rodar os testes

Os testes **não precisam** do Cognito nem do Docker: eles usam um modo de teste
(variável `TEST_SECRET`, configurada automaticamente pelo `tests/conftest.py`) que
simula os tokens JWT, e um banco SQLite temporário.

Basta criar um ambiente virtual (venv) e rodar o pytest:

```bash
# 1. criar e ativar o ambiente virtual (primeira vez)
python3 -m venv venv
source venv/bin/activate

# 2. instalar as dependências
pip install -r requirements.txt

# 3. rodar os testes
python -m pytest tests/ -v
```

## 📁 Estrutura do projeto

```
├── app/                  # Backend FastAPI
│   ├── auth.py           # Validação de JWT e perfis (Cognito)
│   ├── crypto.py         # Decifração híbrida (RSA + AES-GCM)
│   ├── main.py           # Rotas e mecanismos OWASP
│   ├── models.py         # Entidades: Usuario, Post, Comentario
│   ├── static/crypto.js  # Cifração no navegador (Web Crypto API)
│   └── templates/        # Frontend (Jinja2)
├── pdf/                  # 📄 PDFs da entrega
├── tests/                # Testes unitários dos mecanismos OWASP
├── .github/workflows/    # Pipeline de CI
└── docker-compose.yml    # Subida da aplicação
```
