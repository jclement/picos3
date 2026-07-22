# Used by goreleaser: the prebuilt binary is copied in.
FROM alpine:3
RUN apk add --no-cache ca-certificates && adduser -D -H -u 1000 picos3 \
    && mkdir -p /data && chown picos3 /data
COPY picos3 /usr/local/bin/picos3
USER picos3
VOLUME /data
EXPOSE 9000
ENV PICOS3_DATA=/data PICOS3_LISTEN=:9000
ENTRYPOINT ["/usr/local/bin/picos3"]
