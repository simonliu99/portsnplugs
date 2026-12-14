# Debian's NUT server with the dummy-ups driver, serving synthetic values for the readers case.
# upsd.users holds no entry: the hub reads with LIST VAR only, which needs no account.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends nut-server && rm -rf /var/lib/apt/lists/*
COPY deploy/tests/nut/ups.conf deploy/tests/nut/upsd.conf deploy/tests/nut/upsd.users /etc/nut/
COPY fixtures/nut/synthetic.dev /etc/nut/synthetic.dev
COPY deploy/tests/nut/start.sh /usr/local/bin/start-nut
RUN printf 'MODE=netserver\n' > /etc/nut/nut.conf \
    && chown root:nut /etc/nut/* && chmod 0640 /etc/nut/* && chmod 0755 /usr/local/bin/start-nut
EXPOSE 3493
HEALTHCHECK --interval=1s --timeout=2s --retries=30 CMD ["upsc", "ups@127.0.0.1", "ups.status"]
CMD ["/usr/local/bin/start-nut"]
