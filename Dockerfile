FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md LICENSE killswitch.py ./
COPY agent_killswitch ./agent_killswitch

RUN pip install --no-cache-dir --no-deps . \
    && useradd -m -u 10001 appuser \
    && mkdir -p /home/appuser/.agent-killswitch \
    && chown -R appuser:appuser /home/appuser

USER appuser

ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "-m", "agent_killswitch.mcp_server"]
