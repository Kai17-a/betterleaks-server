# syntax=docker/dockerfile:1

# PII analyzer for betterleaks-server: Presidio with spaCy's Japanese model.
FROM python:3.14-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

# Presidio validates emails and URLs with tldextract, which downloads the
# public suffix list on first use. Fetch it now so the running service makes
# no outbound requests. tldextract takes a file lock there, so the service
# user must be able to write to it.
ENV TLDEXTRACT_CACHE=/app/.tldextract
RUN python -c "import tldextract; tldextract.extract('example.com')" \
    && chown -R 65532:65532 /app/.tldextract

COPY pii_service ./pii_service

# docker build --target test -t betterleaks-pii-test presidio
# docker run --rm betterleaks-pii-test
FROM base AS test
RUN pip install pytest==9.2.0
COPY tests ./tests
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"]

FROM base
ENV PII_SERVICE_ADDR=0.0.0.0 \
    PII_SERVICE_PORT=3000
EXPOSE 3000
USER 65532:65532
ENTRYPOINT ["python", "-m", "pii_service.server"]
