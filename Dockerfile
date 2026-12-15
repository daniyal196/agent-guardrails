# Small, non-root image that runs the attack suite against config/policy.yaml.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin agent

COPY guardrails/ guardrails/
COPY config/ config/
COPY data/ data/

USER agent
# Exit code 1 if any attack gets through the hardened policy.
ENTRYPOINT ["python", "-m", "guardrails"]
CMD ["attack"]
