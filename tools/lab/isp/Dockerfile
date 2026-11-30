FROM debian:trixie

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        radvd kea-dhcp6-server iproute2 nftables gettext-base \
        tcpdump iputils-ping procps \
    && rm -rf /var/lib/apt/lists/*

COPY radvd.conf.in kea-dhcp6.json.in br.nft.in entrypoint.sh /etc/lab/
RUN chmod +x /etc/lab/entrypoint.sh

CMD ["/etc/lab/entrypoint.sh"]
