"""
Feature parity: hand-calculated expectations that follow how CICIDS2017 was built.
See the rules at the top of api/pcap_extractor.py.
"""

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Padding
from scapy.utils import wrpcap

from api.pcap_extractor import Packet, build_flows, extract_flows
from model.feature_config import FEATURE_COLS

CLIENT, SERVER = ("10.0.0.1", 5000), ("10.0.0.2", 80)


def pkt(ms, src, dst, length=0, fin=False, proto="TCP"):
    return Packet(int(ms * 1000), *src, *dst, proto, length, fin)


def only_flow(packets):
    result = build_flows(packets)
    assert len(result.flows) == 1
    return result.flows[0]


def test_bidirectional_tcp_flow():
    f = only_flow([
        pkt(0, CLIENT, SERVER, 0),
        pkt(10, SERVER, CLIENT, 0),
        pkt(20, CLIENT, SERVER, 100),
        pkt(50, SERVER, CLIENT, 500),
        pkt(100, CLIENT, SERVER, 0),
    ])
    expected = {
        "dst_port": 80,
        "flow_duration": 100_000,
        "pkt_fwd": 3, "pkt_bwd": 2,
        "bytes_fwd": 100, "bytes_bwd": 500,
        "pkt_len_mean": 100,            # {0, 0, 0, 100, 500, 0} / 6
        "pkt_len_std": 200,             # sqrt((4*100^2 + 0 + 400^2) / 5)
        "pkt_len_max": 500,
        "fwd_iat_mean": 50_000,
        "bwd_iat_mean": 40_000,
        "flow_bytes_per_sec": 6000,
        "flow_pkts_per_sec": 50,
        "down_up_ratio": 0,             # int(2 / 3)
    }
    assert set(expected) == set(FEATURE_COLS)
    assert {k: f[k] for k in expected} == pytest.approx(expected)


def test_matches_a_real_dataset_row():
    """CICIDS2017 row: 2 fwd packets of 7 and 0 bytes, mean 4.666667, std 4.041452."""
    f = only_flow([pkt(0, CLIENT, SERVER, 7), pkt(0.001, CLIENT, SERVER, 0)])
    assert f["pkt_len_mean"] == pytest.approx(4.666667)
    assert f["pkt_len_std"] == pytest.approx(4.041452)
    assert f["flow_bytes_per_sec"] == pytest.approx(7_000_000)


def test_one_way_flow_has_no_backward_traffic():
    f = only_flow([pkt(0, CLIENT, SERVER, 60), pkt(5, CLIENT, SERVER, 60)])
    assert (f["pkt_bwd"], f["bytes_bwd"], f["bwd_iat_mean"]) == (0, 0, 0)
    assert f["pkt_len_mean"] == 60   # no made-up zero-length packet


def test_flows_unlike_training_data_are_not_classified():
    result = build_flows([
        pkt(0, CLIENT, SERVER),                                                   # lone packet
        pkt(0, ("10.0.0.3", 1), SERVER), pkt(0, ("10.0.0.3", 1), SERVER),         # no duration
    ])
    assert result.flows == []
    assert result.not_classified == {"single_packet": 1, "zero_duration": 1}


def test_long_connection_is_split_after_120_seconds():
    second = 1000
    result = build_flows([pkt(t * second, CLIENT, SERVER, 10) for t in (0, 60, 120, 121, 150)])
    assert [f["pkt_fwd"] for f in result.flows] == [3, 2]


def test_flow_ends_at_first_fin():
    result = build_flows([
        pkt(0, CLIENT, SERVER), pkt(1, CLIENT, SERVER, fin=True),
        pkt(2, SERVER, CLIENT), pkt(3, SERVER, CLIENT),
    ])
    assert [(f["src_ip"], f["pkt_fwd"]) for f in result.flows] == [("10.0.0.1", 2), ("10.0.0.2", 2)]


def test_fin_as_first_packet_does_not_end_the_flow():
    """After a close, the other side's FIN and the last ACK form their own flow."""
    result = build_flows([
        pkt(0, CLIENT, SERVER), pkt(1, CLIENT, SERVER, fin=True),
        pkt(2, SERVER, CLIENT, fin=True), pkt(3, CLIENT, SERVER),
    ])
    assert [(f["src_ip"], f["pkt_fwd"], f["pkt_bwd"]) for f in result.flows] == [
        ("10.0.0.1", 2, 0), ("10.0.0.2", 1, 1),
    ]
    assert not result.not_classified


def test_direction_is_kept_after_a_timeout():
    second = 1000
    result = build_flows([
        pkt(0, CLIENT, SERVER), pkt(1 * second, SERVER, CLIENT),
        pkt(130 * second, SERVER, CLIENT, 10), pkt(131 * second, SERVER, CLIENT, 10),
    ])
    later = result.flows[1]
    assert (later["src_ip"], later["dst_port"]) == ("10.0.0.1", 80)
    assert (later["pkt_fwd"], later["pkt_bwd"], later["down_up_ratio"]) == (0, 2, 0)


def test_simultaneous_flows_stay_separate():
    other = ("10.0.0.1", 5001)
    result = build_flows([
        pkt(0, CLIENT, SERVER, 1), pkt(1, other, SERVER, 2),
        pkt(2, SERVER, CLIENT, 3), pkt(3, SERVER, other, 4),
        pkt(4, CLIENT, SERVER, 5, proto="UDP"), pkt(5, SERVER, CLIENT, 6, proto="UDP"),
    ])
    assert sorted((f["proto"], f["bytes_fwd"], f["bytes_bwd"]) for f in result.flows) == [
        ("TCP", 1, 3), ("TCP", 2, 4), ("UDP", 5, 6),
    ]


def test_packets_out_of_order_in_the_file():
    f = only_flow([pkt(10, SERVER, CLIENT, 2), pkt(0, CLIENT, SERVER, 1)])
    assert f["src_ip"] == "10.0.0.1" and f["flow_duration"] == 10_000


def test_reads_payload_lengths_from_a_capture(tmp_path):
    ip = IP(src="10.0.0.1", dst="10.0.0.2")
    packets = [
        Ether() / ip / UDP(sport=1, dport=53) / (b"x" * 30),
        Ether() / ip / UDP(sport=1, dport=53) / (b"x" * 50),
        # Ethernet pads small frames; CICFlowMeter counts the 6 bytes as payload.
        Ether() / ip / TCP(sport=2, dport=80, flags="A") / Padding(b"\0" * 6),
        Ether() / ip / TCP(sport=2, dport=80, flags="A") / Padding(b"\0" * 6),
        Ether() / ip / ICMP(),
    ]
    for i, p in enumerate(packets):
        p.time = 1000 + i / 1000
    path = str(tmp_path / "t.pcap")
    wrpcap(path, packets)

    result = extract_flows(path)
    assert [(f["proto"], f["bytes_fwd"]) for f in result.flows] == [("UDP", 80), ("TCP", 12)]
    assert result.ignored_packets == 1
