FROM debian:trixie

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        radvd kea-dhcp6-server dnsmasq-base iproute2 nftables gettext-base \
        tcpdump iputils-ping procps \
    && rm -rf /var/lib/apt/lists/*

COPY radvd.conf.in kea-dhcp6.json.in br-v6plus.nft.in br-ocn.nft.in br-dslite.nft.in entrypoint.sh profile.sh /etc/lab/
RUN chmod +x /etc/lab/entrypoint.sh /etc/lab/profile.sh

CMD ["/etc/lab/entrypoint.sh"]
