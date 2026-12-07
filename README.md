Implemented so far:

Testing Environment: an isolated network with the client, attacker, cert-gen, DNS service and HTTPS service.

Basic ARP Poisoning.

DNS Cache Poisoning for the simplified model of recursive DNS. The attacker asks the DNS resolver for the IP of the domain.
Then, the attacker sends answers with their own IP to the recursive DNS, trying every single transaction ID. The attack works if the reply from the authoritative server is delayed by 250ms.
