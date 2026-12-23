FROM alpine:3.20

RUN apk add --no-cache dnsmasq iproute2

COPY dns/dns-auth/dnsmasq.conf /etc/dnsmasq.conf
COPY entrypoint-route.sh /entrypoint-route.sh
RUN chmod +x /entrypoint-route.sh

EXPOSE 53/udp 53/tcp

ENTRYPOINT ["/entrypoint-route.sh"]
CMD ["dnsmasq", "--keep-in-foreground", "--user=root", "--conf-file=/etc/dnsmasq.conf"]
