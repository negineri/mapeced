FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 iproute2 iputils-ping tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY whoami.py entrypoint.sh /etc/lab/
RUN chmod +x /etc/lab/entrypoint.sh

CMD ["/etc/lab/entrypoint.sh"]
