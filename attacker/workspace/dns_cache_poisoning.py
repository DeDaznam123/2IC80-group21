from scapy.all import *

DNS_RES_IP = "10.20.0.50"
DNS_LISTEN_PORT = 53
TARGET_DOMAIN = "server.lab"

def query_dns(domain : str, resolver_ip : str, destination_port):
    send(IP(dst = resolver_ip)/ UDP(dport = destination_port)/ 
    DNS(qd = DNSQR(qname = domain),  rd = 1), verbose = 0)
    
def main():
    query_dns(TARGET_DOMAIN, DNS_RES_IP, DNS_LISTEN_PORT)

if __name__ == "__main__":
    main()
    
