FROM ubuntu:20.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q && apt-get install -qy --no-install-recommends \
  ca-certificates curl logrotate systemd systemd-sysv
CMD ["/sbin/init"]
