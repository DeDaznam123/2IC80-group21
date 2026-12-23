import time
import ipaddress
import subprocess
from collections import defaultdict

from scapy.all import sniff, IP, UDP, TCP, DNS, conf, get_if_addr
from network_mapping import arp_network_discovery
from model import Victim
from iface import ensure_iface


class Profiler:
    def __init__(self, hosts: list[Victim]):
        self.by_ip = {v.ip: v for v in hosts}
        self._dns_servers = defaultdict(set)   # ip -> {resolver ip}
        self._upstreams = defaultdict(set)     # resolver ip -> {auth ip}

    def on_pkt(self, p) -> None:
        if not p.haslayer(IP):
            return
        src, dst = p[IP].src, p[IP].dst

        v = self.by_ip.get(src)
        if v is not None and src != dst:
            v.peers[dst] = v.peers.get(dst, 0) + 1

        self._handle_dns(p, src, dst)
        self._handle_tls(p, src)
        self._handle_http(p, src)

    def _handle_dns(self, p, src, dst):
        if not (p.haslayer(UDP) and p.haslayer(DNS)):
            return
        udp, dns = p[UDP], p[DNS]

        # query: client -> resolver (dport 53)
        if udp.dport == 53 and dns.qd is not None:
            qname = dns.qd.qname.decode(errors="ignore").rstrip(".")
            v = self.by_ip.get(src)
            if v is not None:
                v.dns_queries[qname] = v.dns_queries.get(qname, 0) + 1
                self._dns_servers[src].add(dst)
                if v.is_resolver and dst not in self.by_ip:
                    self._upstreams[src].add(dst)
                    if udp.sport not in v.upstream_src_ports:
                        v.upstream_src_ports.append(udp.sport)
                    v.last_forwarded = dict(qname=qname, txid=dns.id,
                                            sport=udp.sport, ts=time.time())

        # response: resolver -> client (sport 53)
        if udp.sport == 53 and dst in self.by_ip:
            self._dns_servers[dst].add(src)

    def _handle_tls(self, p, src):
        if not (p.haslayer(TCP) and p.haslayer("TLS") and p["TLS"].msg):
            return
        v = self.by_ip.get(src)
        if v is None:
            return
        try:
            for ext in getattr(p["TLS"].msg[0], "ext", []):
                if getattr(ext, "type", None) == 0 and getattr(ext, "servernames", None):
                    for sn in ext.servernames:
                        name = sn.servername.decode(errors="ignore")
                        v.tls_sni[name] = v.tls_sni.get(name, 0) + 1
        except Exception:
            pass

    def _handle_http(self, p, src):
        if not (p.haslayer(TCP) and p.haslayer("Raw")):
            return
        raw = bytes(p["Raw"].load)
        if not raw.startswith((b"GET ", b"POST ", b"HEAD ")):
            return
        v = self.by_ip.get(src)
        if v is None:
            return
        for line in raw.split(b"\r\n"):
            if line.lower().startswith(b"host:"):
                host = line.split(b":", 1)[1].strip().decode(errors="ignore")
                v.http_hosts[host] = v.http_hosts.get(host, 0) + 1
                break

    def apply(self, hosts: list[Victim]) -> list[Victim]:
        for v in hosts:
            if self._dns_servers.get(v.ip):
                v.dns_server = sorted(self._dns_servers[v.ip])[0]
                if v.dns_server in self.by_ip:
                    v.dns_server_mac = self.by_ip[v.dns_server].mac
            if self._upstreams.get(v.ip):
                v.upstream = sorted(self._upstreams[v.ip])[0]
        return hosts


def profile(hosts: list[Victim], timeout: int = 45) -> list[Victim]:
    """Sniff traffic and enrich each host with observed DNS/peer/TLS/HTTP data."""
    ensure_iface()
    prof = Profiler(hosts)
    print(f"[*] Sniffing {timeout}s to build victim profiles...")
    sniff(iface=conf.iface, filter="udp port 53 or tcp", prn=prof.on_pkt,
          timeout=timeout, store=False)
    return prof.apply(hosts)


def default_subnet() -> str:
    """Auto-detect the local subnet from the active interface."""
    iface = ensure_iface()
    try:
        out = subprocess.check_output(
            ["ip", "-o", "-f", "inet", "addr", "show", iface],
            text=True, stderr=subprocess.DEVNULL,
        )
        for line in out.splitlines():
            parts = line.split()
            if "inet" in parts:
                cidr = parts[parts.index("inet") + 1]
                return str(ipaddress.ip_interface(cidr).network)
    except Exception:
        pass
    # last-resort fallback: derive /24 from the interface IP
    ip = get_if_addr(iface)
    if ip and ip != "0.0.0.0":
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    return "0.0.0.0/0"


def _local_ip(iface: str) -> str | None:
    ip = get_if_addr(iface)
    return ip if ip and ip != "0.0.0.0" else None


def discover_hosts(subnet: str | None = None) -> list[Victim]:
    """ARP-scan the local subnet. If subnet is None, auto-detect it."""
    iface = ensure_iface()
    subnet = subnet or default_subnet()
    hosts = arp_network_discovery(subnet)
    my_ip = _local_ip(iface)

    out: list[Victim] = []
    seen = set()
    for h in hosts:
        if not h.ipv4 or h.ipv4 in seen:
            continue
        # skip ourselves
        if my_ip and h.ipv4 == my_ip:
            continue
        seen.add(h.ipv4)
        v = Victim(ip=h.ipv4, mac=h.mac, hostnames=list(h.hostname))
        if v.hostnames and "dns" in v.hostnames[0].lower():
            v.is_resolver = True
        out.append(v)
    return out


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