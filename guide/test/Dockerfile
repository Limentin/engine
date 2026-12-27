# The computer of somebody who has never seen Limentin.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
# A server has more than the image, such as logrotate. NGINX and PHP are only downloaded, for the
# chapters that need them, and only an image throws away what was downloaded.
RUN rm /etc/apt/apt.conf.d/docker-clean && apt-get update -q && apt-get install -qy --no-install-recommends \
    ca-certificates curl logrotate openssl python3 sudo systemd systemd-sysv \
  && apt-get install -qy --no-install-recommends --download-only nginx php-fpm
RUN useradd --create-home --shell /bin/bash sam && echo "sam ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/sam
# Without a terminal, curl would show its progress.
RUN printf 'silent\nshow-error\n' > /home/sam/.curlrc
CMD ["/sbin/init"]
