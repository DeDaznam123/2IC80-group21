from scapy.all import conf, get_if_addr

def pick_iface() -> str:
    """Return the first non-loopback interface with an IPv4 address."""
    for iface in conf.ifaces.values():
        name = iface.name
        if name == "lo":
            continue
        try:
            addr = get_if_addr(name)
            if addr and addr != "0.0.0.0":
                return name
        except Exception:
            pass
    return "eth0"

def ensure_iface(name: str | None = None) -> str:
    chosen = name or pick_iface()
    conf.iface = chosen
    return chosen