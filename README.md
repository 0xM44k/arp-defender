# ARP defender

Reads ARP traffic from a PCAP. A MAC that conflicts with a known binding is reported, and the legitimate binding is pinned in the report. The claimed IP is not blocked. A conflicting gratuitous claim is marked as such. No packets are sent.

`data/arp-broadcast.pcap` is a public ARP broadcast capture (BruteShark examples): 622 packets, no blocks.

```text
python -m arp_defender data/arp-broadcast.pcap --config configs/lab.json --out report.json
python -m pytest
```

Set `PYTHONPATH=src` if the package is not installed.
