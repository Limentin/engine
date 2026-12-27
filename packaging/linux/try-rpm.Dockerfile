FROM almalinux/9-init
RUN command -v curl
CMD ["/sbin/init"]
