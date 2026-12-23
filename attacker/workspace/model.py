from dataclasses import dataclass, field
from typing import List, Optional, Dict


@dataclass
class Victim:
    ip: str
    mac: Optional[str] = None
    hostnames: List[str] = field(default_factory=list)

    dns_server: Optional[str] = None
    dns_server_mac: Optional[str] = None
    peers: Dict[str, int] = field(default_factory=dict)
    dns_queries: Dict[str, int] = field(default_factory=dict)
    tls_sni: Dict[str, int] = field(default_factory=dict)
    http_hosts: Dict[str, int] = field(default_factory=dict)

    is_resolver: bool = False
    upstream: Optional[str] = None
    upstream_src_ports: List[int] = field(default_factory=list)
    last_forwarded: Optional[dict] = None

    @property
    def label(self) -> str:
        if self.hostnames:
            return self.hostnames[0].split(".", 1)[0]
        return self.ip

    def to_dict(self) -> dict:
        return {
            "ip": self.ip, "mac": self.mac, "hostnames": self.hostnames,
            "dns_server": self.dns_server, "dns_server_mac": self.dns_server_mac,
            "peers": self.peers, "dns_queries": self.dns_queries,
            "tls_sni": self.tls_sni, "http_hosts": self.http_hosts,
            "is_resolver": self.is_resolver, "upstream": self.upstream,
            "upstream_src_ports": self.upstream_src_ports,
            "last_forwarded": self.last_forwarded,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Victim":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})