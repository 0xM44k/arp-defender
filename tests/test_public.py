from pathlib import Path

from arp_defender.config import load_config
from arp_defender.run import inspect

ROOT = Path(__file__).resolve().parents[1]


def test_public_arp_broadcast_does_not_block_an_ip():
    report = inspect(ROOT / "data" / "arp-broadcast.pcap", load_config(ROOT / "configs" / "lab.json"), reader="native")
    assert report["packet_count"] > 0
    assert report["enforcement"]["active_blocks"] == []
    assert not any(item["action"] == "block_ip" for item in report["decisions"])
