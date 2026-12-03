# ARP defender

This reads an ARP capture and compares each claim with the bindings in the config.

A static binding is an IP you already trust, mapped to one MAC. When another MAC claims that IP, the report does three things:

- records the conflict, and marks it gratuitous when the sender and target addresses are the same
- recommends isolating that MAC at the switch
- pins the legitimate MAC, so the report says which binding to keep

It does not block the IP. That address is the one being spoofed, and blocking it would take the real host offline. The tool does not send ARP replies, gratuitous announcements, or any other packet. A config with `live_capture` set to true is rejected. This build only reads a file.

The lab config pins `192.0.2.1` to `aa:bb:cc:dd:ee:01`. `data/arp-broadcast.pcap` is "ARP - Broadcast.pcap" from the BruteShark examples: https://github.com/odedshimon/BruteShark/tree/master/Pcap_Examples. On that file: 622 packets, no blocks.

```text
python -m arp_defender data/arp-broadcast.pcap --config configs/lab.json --out report.json
python -m pytest
```

Set `PYTHONPATH=src` if the package is not installed. In the report, `executed` stays false.
