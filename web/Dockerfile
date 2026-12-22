FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS ui
WORKDIR /build
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-alpine3.25@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
# 使用同一稳定分支的签名包，避免依赖滚动仓库中会被替换的 APK 文件。
RUN test "$(apk --print-arch)" = x86_64 \
    && apk add --no-cache --upgrade \
        'busybox>=1.38.0-r12' 'busybox-binsh>=1.38.0-r12' 'ssl_client>=1.38.0-r12' \
        'krb5-libs>=1.22.5-r0' 'sqlite-libs>=3.54.1-r1' \
    && python -c 'import sqlite3; assert sqlite3.sqlite_version_info >= (3, 54, 0); print("SQLite", sqlite3.sqlite_version)'
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY __init__.py /app/web/__init__.py
COPY backend/ /app/web/backend/
COPY container_entry.py healthcheck.py access_policy.py /app/web/
COPY --from=ui /build/dist/ /app/static/
RUN chmod -R a+rX /app/web /app/static
USER 10100:10100
ENTRYPOINT ["python", "-m", "web.container_entry"]
