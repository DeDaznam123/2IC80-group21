FROM alpine:3.20

RUN apk add --no-cache openssl

WORKDIR /certs
CMD ["/bin/sh", "/certs/generate-certs.sh"]
