FROM node:22-bookworm-slim AS web
WORKDIR /build
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src ./src
RUN npm run build

FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends age openssl && rm -rf /var/lib/apt/lists/*
COPY hub/requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir --no-deps -r requirements.lock && pip check
COPY hub /app/hub
COPY fixtures /app/fixtures
RUN chmod 0644 /app/fixtures/generic/site.json
COPY --from=web /build/dist /app/web/dist
COPY web/src/components/ui/LICENSE-shadcn-ui.md /app/licenses/shadcn-ui.md
RUN mkdir /data && chown 10001:10001 /data
ARG VCS_REF
LABEL org.opencontainers.image.revision="$VCS_REF" \
      org.opencontainers.image.source="https://github.com/simonliu99/portsnplugs"
USER 10001:10001
EXPOSE 8443
HEALTHCHECK --interval=5s --timeout=3s --start-period=20s --retries=5 CMD ["python", "-m", "hub.serve", "ready"]
CMD ["python", "-m", "hub.serve"]
