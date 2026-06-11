# =============================================================
# Dockerfile — empacota a app FastAPI em uma imagem mínima.
# Usar imagem "slim" reduz a superfície de ataque: menos
# pacotes instalados = menos vulnerabilidades potenciais.
# =============================================================

FROM python:3.11-slim

# Define o diretório de trabalho dentro do container
WORKDIR /app

# Copia primeiro só o requirements.txt para aproveitar o cache
# de camadas do Docker: só reinstala dependências quando o
# requirements.txt mudar.
COPY requirements.txt .

# Instala dependências sem cache local (imagem menor)
RUN pip install --no-cache-dir -r requirements.txt

# Copia o restante do código da aplicação
COPY . .

# Comando padrão de produção (sem --reload).
# No docker-compose.yml o comando é sobrescrito com --reload
# para facilitar o desenvolvimento local.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
