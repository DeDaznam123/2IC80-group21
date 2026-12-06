import subprocess
from dataclasses import dataclass, field
from typing import Optional, List
import xml.etree.ElementTree as et


@dataclass
class Host:
    hostname: List[str] = field(default_factory=list)
    ipv4: Optional[str] = None
    ipv6: Optional[str] = None
    mac: Optional[str] = None

def network_map(target: str, flags: list):
    try:

        if "-oX" not in flags:
            raise AttributeError("-oX not in flags, the output of nmap will not be in XML format") 
        # Run nmap with the passed flags. text=true means that input and output are both strings.
        # and check=true makes the function return an error if the return code not equal to 0.
        result = subprocess.run(
            ["nmap"] +  flags + [target],
            capture_output=True,
            text=True,
            check=True
        )

        # Parse XML output
        root = et.fromstring(result.stdout)

        hosts = []

        # Iterate through discovered hosts
        for host_element in root.findall("host"):

            # Skip hosts that aren't up
            status = host_element.find("status")

            if status is None or status.get("state") != "up":
                continue

            # Create a new Host object
            host = Host()

            if host_element.find("hostnames") is not None:
                for hostname in host_element.find("hostnames").findall("hostname"):
                    name = hostname.get("name")
                    if name: host.hostname.append(name)

            # Iterate through address elements
            for address in host_element.findall("address"):

                addr_type = address.get("addrtype")
                addr_value = address.get("addr")

                if addr_type == "ipv4":
                    host.ipv4 = addr_value

                elif addr_type == "ipv6":
                    host.ipv6 = addr_value

                elif addr_type == "mac":
                    host.mac = addr_value

            # Add host if at least one address was found
            if host.ipv4 or host.ipv6 or host.mac:
                hosts.append(host)

        return hosts

    except FileNotFoundError:
        print("Nmap executable not found.")

    except subprocess.TimeoutExpired:
        print("Nmap scan timed out.")

    except subprocess.CalledProcessError as error:
        print("Nmap execution failed:", error.stderr)

    except et.ParseError:
        print("Could not parse Nmap XML output.")

    return []

def syn_scan(target: str):
    return network_map(target, ["-sS", "-oX", "-"])

def fin_scan(target: str):
    return network_map(target, ["-sF", "-oX", "-"])

def null_scan(target: str):
    return network_map(target, ["-sN", "-oX", "-"])

def xmas_scan(target: str):
    return network_map(target, ["-sX", "-oX", "-"])

def network_discovery(target: str):
    return network_map(target, ["-sn", "-oX", "-"])

def arp_network_discovery(target: str):
    return network_map(target, ["-sn", "-PR", "-oX", "-"]) 