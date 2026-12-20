FROM python:3.11-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY configs ./configs
COPY alembic ./alembic

RUN pip install --no-cache-dir -e .

EXPOSE 8000
CMD ["uvicorn", "verity.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
