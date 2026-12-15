# Independent net-snmp server and client for the synthetic Sentry qualification.
FROM debian:bookworm-slim
ENV MIBS=""
RUN apt-get update && apt-get install -y --no-install-recommends snmpd snmp python3 \
    && rm -rf /var/lib/apt/lists/*
COPY fixtures/snmp/*.walk /walks/
COPY deploy/tests/snmp/serve-walk.py deploy/tests/snmp/start.sh /usr/local/bin/
RUN chmod 0755 /usr/local/bin/start.sh
EXPOSE 1161/udp
HEALTHCHECK --interval=1s --timeout=3s --retries=30 CMD ["snmpget", "-v2c", "-c", "SYNTH-RO-COMMUNITY-42", "-On", "-t", "1", "-r", "0", "127.0.0.1:1161", ".1.3.6.1.2.1.1.1.0"]
ENTRYPOINT []
CMD ["/usr/local/bin/start.sh", "other"]
