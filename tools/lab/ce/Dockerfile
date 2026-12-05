FROM debian:trixie

ENV container=docker

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus iproute2 nftables \
        tcpdump curl iputils-ping procps ca-certificates \
        systemd-resolved netbase ndisc6 radvd ndppd \
    && rm -rf /var/lib/apt/lists/*

# systemd-networkd で WAN を管理する。コンテナに不要なユニットは止める
RUN systemctl enable systemd-networkd.service \
    && systemctl disable systemd-networkd-wait-online.service \
    && systemctl mask \
        getty@tty1.service console-getty.service \
        systemd-firstboot.service systemd-udevd.service \
        systemd-udevd-control.socket systemd-udevd-kernel.socket \
        systemd-timesyncd.service systemd-modules-load.service \
    && systemctl disable systemd-resolved.service \
    && (systemctl disable radvd.service ndppd.service || true) \
    && mkdir -p /etc/mapeced

# systemd-networkd は /sys が書き込み可能だと udev の初期化完了を待つ（udev_available()）。
# コンテナでは udev を動かさないため、/sys を読み取り専用にしてから systemd を起動する。
# /sys/fs/cgroup は別マウントなので影響しない
RUN printf '#!/bin/sh\nmount -o remount,ro /sys\nexec /sbin/init "$@"\n' > /usr/local/sbin/lab-init \
    && chmod +x /usr/local/sbin/lab-init

# mapeced.service はバインドマウントし、lab.sh が設定を置いてから起動する
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/local/sbin/lab-init"]
