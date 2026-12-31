FROM debian:bookworm-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server sudo procps \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd \
    && useradd -m -s /bin/bash pawel \
    && useradd -m -s /bin/bash sbsadmin \
    && echo 'sbsadmin:adm-Pa55-word' | chpasswd \
    && echo 'sbsadmin ALL=(ALL:ALL) ALL' > /etc/sudoers.d/sbsadmin \
    && usermod -p '*' pawel

COPY sshd_config /etc/ssh/sshd_config

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
