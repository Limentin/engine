# The gateway in a container, built from the code in this folder. Two images come out of it:
#
#   docker build --tag limentin:alpine .                   Alpine, with a shell to look around
#   docker build --tag limentin:static --target static .   the program and not one file more
#
# The image of a release is another one: `packaging/image.sh` makes it out of the finished archives.
ARG ALPINE=3.25

FROM rust:1.100.1-alpine AS build
WORKDIR /engine
COPY . .
# `rust-toolchain.toml` also asks for clippy and rustfmt, which would be downloaded for nothing.
ENV RUSTUP_TOOLCHAIN=1.100.1
# On Alpine, Rust links everything into the program, so it also runs where there is nothing else.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/engine/target \
    cargo build --release --locked --package limentin \
    && install -D target/release/limentin /out/limentin

# No config, no certificates, no folders: what a config needs is mounted.
FROM scratch AS static
COPY --from=build /out/limentin /limentin
USER 65532:65532
EXPOSE 80 443 443/udp
ENTRYPOINT ["/limentin"]
CMD ["run", "/etc/limentin/limentin.toml"]

# The last one is what `docker build .` makes.
FROM alpine:${ALPINE} AS alpine
RUN addgroup -S -g 65532 limentin \
    && adduser -S -D -H -u 65532 -G limentin limentin \
    && install -d -o limentin -g limentin \
      /etc/limentin /var/lib/limentin /var/cache/limentin /var/log/limentin /run/limentin
COPY --from=build /out/limentin /usr/bin/limentin
COPY --chown=limentin:limentin packaging/limentin.toml /etc/limentin/limentin.toml
USER limentin
EXPOSE 80 443 443/udp
VOLUME /var/lib/limentin
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s CMD ["/usr/bin/limentin", "status"]
ENTRYPOINT ["/usr/bin/limentin"]
CMD ["run", "/etc/limentin/limentin.toml"]
