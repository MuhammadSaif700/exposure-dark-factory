FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 EXPOSURE_DB=/app/data/exposure.db
COPY domain.py server.py versions.py planning.py dashboard.html ./
CMD ["python", "server.py"]
