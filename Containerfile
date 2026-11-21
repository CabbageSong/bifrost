FROM docker.io/library/alpine:3.20
RUN apk add --no-cache ca-certificates
COPY bin/release/starbase /usr/local/bin/starbase
RUN ln -s /usr/local/bin/starbase /usr/local/bin/dsh-signal-server
EXPOSE 10001
ENTRYPOINT ["/usr/local/bin/starbase"]
CMD ["-addr", ":10001", "-tls-cert", "/etc/letsencrypt/live/c.phenix.my/fullchain.pem", "-tls-key", "/etc/letsencrypt/live/c.phenix.my/privkey.pem"]
