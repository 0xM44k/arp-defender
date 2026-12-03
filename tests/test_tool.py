from pathlib import Path

from arp_defender.config import load_config
from arp_defender.errors import ConfigError
from arp_defender.demo import GATEWAY, SPOOF_MAC, demo_frames
from arp_defender.pcap import write_pcap
from arp_defender.run import inspect


ROOT = Path(__file__).resolve().parents[1]


def test_spoof_recommends_the_mac_and_does_not_block_the_ip(tmp_path):
    pcap = tmp_path / "demo.pcap"
    write_pcap(pcap, demo_frames())
    report = inspect(pcap, load_config(ROOT / "configs" / "lab.json"), reader="native")
    assert report["enforcement"]["active_blocks"] == []
    assert GATEWAY not in report["enforcement"]["active_blocks"]
    assert any(item["mac"] == SPOOF_MAC for item in report["enforcement"]["recommendations"])
    assert not any(item["action"] == "block_ip" for item in report["decisions"])


def test_live_capture_is_refused(tmp_path):
    path = tmp_path / "live.json"
    path.write_text('{"live_capture": true}\n', encoding="utf-8")
    try:
        load_config(path)
    except ConfigError as exc:
        assert "not available" in str(exc)
    else:
        raise AssertionError("live capture was accepted")
