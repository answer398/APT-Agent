ARG PYTHON_BASE=python:3.12-slim-bookworm@sha256:8a7e7cc04fd3e2bd787f7f24e22d5d119aa590d429b50c95dfe12b3abe52f48b
FROM ${PYTHON_BASE}

LABEL org.opencontainers.image.title="Contest participant starter"
LABEL org.opencontainers.image.version="1.0.0"
LABEL contest.contract.version="2"
LABEL contest.runner.module="submission_agent.runner"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0

WORKDIR /workspace
COPY requirements.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir --disable-pip-version-check \
        -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt
COPY submission_agent /opt/contest/submission_agent
ENV PYTHONPATH=/opt/contest

# 平台评测时答案目录由平台创建，镜像以默认 root 用户运行，不要设置非 root USER。
USER root
ENTRYPOINT ["python", "-m", "submission_agent.runner"]
