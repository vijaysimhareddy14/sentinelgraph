FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY sentinelgraph ./sentinelgraph
COPY rules ./rules
COPY data ./data
COPY dashboard ./dashboard
RUN pip install --no-cache-dir . && useradd -m sg
USER sg
EXPOSE 8000
CMD ["uvicorn", "sentinelgraph.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
