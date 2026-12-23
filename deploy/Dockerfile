FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS web
WORKDIR /build
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src ./src
ARG VCS_REF
ARG APP_VERSION
ARG SOURCE_URL
RUN PORTSNPLUGS_PACKAGED=1 npm run build && mkdir /build/license-evidence && \
    mv dist/.vite/dependency-*.json /build/license-evidence/

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN --mount=type=bind,source=deploy/debian,target=/run/debian python3 /run/debian/install.py install
COPY hub/requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: --no-deps -r requirements.lock && pip check

FROM runtime AS dependency-license-audit
ARG TARGETPLATFORM
RUN --mount=type=bind,source=.,target=/audit/source \
    --mount=type=bind,from=web,source=/build,target=/audit/web \
    cd /audit/source && python -m scripts.dependency_licenses report --platform "$TARGETPLATFORM" \
    --web /audit/web --evidence /audit/web/license-evidence --out /audit/out

FROM scratch AS dependency-license-report
COPY --from=dependency-license-audit /audit/out/ /

FROM runtime
ARG TARGETPLATFORM
RUN --mount=type=bind,source=.,target=/audit/source \
    --mount=type=bind,from=dependency-license-report,source=/,target=/audit/out \
    cd /audit/source && python -m scripts.dependency_licenses check --platform "$TARGETPLATFORM" --out /audit/out
COPY hub /app/hub
COPY fixtures /app/fixtures
RUN chmod 0644 /app/fixtures/generic/site.json
COPY --from=web /build/dist /app/web/dist
COPY LICENSE /app/licenses/LICENSE
COPY deploy/licenses/notices/base/cpython/ /app/licenses/base/cpython/
RUN rm /usr/local/lib/python3.13/site-packages/pip-26.2.2.dist-info/licenses/src/pip/_vendor/cachecontrol/LICENSE.txt
COPY web/src/components/ui/LICENSE-shadcn-ui.md /app/licenses/shadcn-ui.md
COPY --from=dependency-license-report /THIRD-PARTY-NOTICES.txt /app/licenses/THIRD-PARTY-NOTICES.txt
COPY --from=dependency-license-report /THIRD-PARTY-WEB-NOTICES.txt /app/web/dist/assets/THIRD-PARTY-WEB-NOTICES.txt
RUN ln -s GFDL-1.3 /usr/share/common-licenses/GFDL-3 && mkdir /data && chown 10001:10001 /data
ARG VCS_REF
LABEL org.opencontainers.image.revision="$VCS_REF" \
      org.opencontainers.image.source="https://github.com/simonliu99/portsnplugs" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"
USER 10001:10001
EXPOSE 8443
HEALTHCHECK --interval=5s --timeout=3s --start-period=20s --retries=5 CMD ["python", "-m", "hub.serve", "ready"]
CMD ["python", "-m", "hub.serve"]
