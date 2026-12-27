# The computer of somebody who has never seen Limentin.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q && apt-get install -qy --no-install-recommends \
  ca-certificates curl python3 sudo systemd systemd-sysv
RUN useradd --create-home --shell /bin/bash sam && echo "sam ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/sam
# Without a terminal, curl would show its progress.
RUN printf 'silent\nshow-error\n' > /home/sam/.curlrc
CMD ["/sbin/init"]
