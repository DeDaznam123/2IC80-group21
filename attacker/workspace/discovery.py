import time
import ipaddress
from collections import defaultdict

from scapy.all import sniff, IP, UDP, TCP, DNS, DNSQR, conf
from network_mapping import arp_network_discovery
from model import Victim
from iface import ensure_iface

DEFAULT_SUBNET = "10.20.0.0/24"
_net = ipaddress.ip_network(DEFAULT_SUBNET)


def _is_local(ip: str, net=_net) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def discover_hosts(subnet: str = DEFAULT_SUBNET) -> list[Victim]:
    hosts = arp_network_discovery(subnet)
    out: list[Victim] = []
    seen = set()
    for h in hosts:
        if not h.ipv4 or h.ipv4 in seen:
            continue
        # skip the bridge gateway (.1)
        if h.ipv4.endswith(".1"):
            continue
        seen.add(h.ipv4)
        v = Victim(ip=h.ipv4, mac=h.mac, hostnames=list(h.hostname))
        if v.hostnames and "dns" in v.hostnames[0].lower():
            v.is_resolver = True
        out.append(v)
    return out


def profile(hosts: list[Victim], timeout: int = 45, net=_net) -> list[Victim]:
    ensure_iface()
    by_ip = {v.ip: v for v in hosts}
    dns_map = defaultdict(set)
    resolver_upstream = defaultdict(set)
    resolver_src_ports = defaultdict(set)
    resolver_txids = defaultdict(list)
    peers = defaultdict(lambda: defaultdict(int))
    tls_sni = defaultdict(lambda: defaultdict(int))
    http_hosts = defaultdict(lambda: defaultdict(int))

    def on_pkt(p):
        if not p.haslayer(IP):
            return
        src, dst = p[IP].src, p[IP].dst
        if src in by_ip and dst in by_ip and src != dst:
            peers[src][dst] += 1

        if p.haslayer(UDP) and p[UDP].dport == 53 and p.haslayer(DNS):
            dns = p[DNS]
            if dns.qd is not None:
                qname = dns.qd.qname.decode(errors="ignore").rstrip(".")
                if src in by_ip:
                    by_ip[src].dns_queries[qname] = by_ip[src].dns_queries.get(qname, 0) + 1
                    dns_map[src].add(dst)
                    if by_ip[src].is_resolver and _is_local(dst, net):
                        resolver_upstream[src].add(dst)
                        resolver_src_ports[src].add(p[UDP].sport)
                        resolver_txids[src].append(
                            dict(qname=qname, txid=dns.id,
                                 sport=p[UDP].sport, ts=time.time()))

        if p.haslayer(UDP) and p[UDP].sport == 53 and p.haslayer(DNS):
            if dst in by_ip:
                dns_map[dst].add(src)

        if p.haslayer(TCP) and p.haslayer("TLS") and p["TLS"].msg:
            try:
                for ext in getattr(p["TLS"].msg[0], "ext", []):
                    if getattr(ext, "type", None) == 0 and getattr(ext, "servernames", None):
                        for sn in ext.servernames:
                            name = sn.servername.decode(errors="ignore")
                            if src in by_ip:
                                tls_sni[src][name] += 1
            except Exception:
                pass

        if p.haslayer(TCP) and p.haslayer("Raw"):
            raw = bytes(p["Raw"].load)
            if raw.startswith((b"GET ", b"POST ", b"HEAD ")):
                for line in raw.split(b"\r\n"):
                    if line.lower().startswith(b"host:"):
                        host = line.split(b":", 1)[1].strip().decode(errors="ignore")
                        if src in by_ip:
                            http_hosts[src][host] += 1
                        break

    print(f"[*] Sniffing {timeout}s to build victim profiles...")
    sniff(iface=conf.iface, filter="udp port 53 or tcp", prn=on_pkt,
          timeout=timeout, store=False)

    for v in hosts:
        if v.ip in dns_map:
            v.dns_server = sorted(dns_map[v.ip])[0]
            if v.dns_server in by_ip:
                v.dns_server_mac = by_ip[v.dns_server].mac
        v.peers = dict(peers.get(v.ip, {}))
        v.tls_sni = dict(tls_sni.get(v.ip, {}))
        v.http_hosts = dict(http_hosts.get(v.ip, {}))
        if v.ip in resolver_upstream and resolver_upstream[v.ip]:
            v.upstream = sorted(resolver_upstream[v.ip])[0]
            v.upstream_src_ports = sorted(resolver_src_ports[v.ip])
            if resolver_txids[v.ip]:
                v.last_forwarded = resolver_txids[v.ip][-1]
    return hosts


def print_profiles(hosts: list[Victim]):
    for v in hosts:
        print(f"  {v.label} ({v.ip})")
        if v.mac:
            print(f"      mac        : {v.mac}")
        if v.dns_server:
            print(f"      dns_server : {v.dns_server}" +
                  (f" ({v.dns_server_mac})" if v.dns_server_mac else ""))
        if v.peers:
            print("      peers      : " +
                  ", ".join(f"{ip}(x{n})" for ip, n in v.peers.items()))
        if v.dns_queries:
            print("      queries    : " +
                  ", ".join(f"{k}(x{n})" for k, n in v.dns_queries.items()))
        if v.tls_sni:
            print("      tls_sni    : " +
                  ", ".join(f"{k}(x{n})" for k, n in v.tls_sni.items()))
        if v.http_hosts:
            print("      http_hosts : " +
                  ", ".join(f"{k}(x{n})" for k, n in v.http_hosts.items()))
        if v.is_resolver:
            print(f"      upstream   : {v.upstream}")
            if v.upstream_src_ports:
                print(f"      src_ports  : {v.upstream_src_ports[:10]}")