# The image with the gateway. `packaging/image.sh` makes it out of the archives for Linux.
#
# There is no shell in it. The config goes to /etc/limentin/limentin.toml, and what has to be there
# after a restart is in /var/lib/limentin.
FROM gcr.io/distroless/cc-debian13:nonroot
ARG TARGETARCH
COPY --chown=0:0 $TARGETARCH/bin/limentin /usr/bin/limentin
COPY --chown=0:0 $TARGETARCH/share/ /usr/share/
COPY --chown=65532:65532 $TARGETARCH/share/limentin/limentin.toml /etc/limentin/limentin.toml
COPY --chown=65532:65532 empty/ /var/lib/limentin/
COPY --chown=65532:65532 empty/ /var/cache/limentin/
COPY --chown=65532:65532 empty/ /var/log/limentin/
COPY --chown=65532:65532 empty/ /run/limentin/
EXPOSE 80 443 443/udp
VOLUME /var/lib/limentin
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s CMD ["/usr/bin/limentin", "status"]
ENTRYPOINT ["/usr/bin/limentin"]
CMD ["run", "/etc/limentin/limentin.toml"]
