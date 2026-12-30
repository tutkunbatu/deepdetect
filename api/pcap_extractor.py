"""
deepdetect - PCAP flow extractor

Turns a capture into the flow features the model was trained on. The rules
follow CICFlowMeter as used to build CICIDS2017, including its quirks, because
the model only works if both sides measure the same thing:

  * a flow is a bidirectional 5-tuple; the first packet sets the forward direction
  * a flow ends at the first FIN, unless that FIN is its first packet
  * a flow also ends 120 s after it started; if the connection goes on, the next
    flow keeps the original forward direction
  * the first packet's length is counted twice in the length mean and std
  * std is the sample standard deviation
  * down/up ratio is an integer division

Flows the training data never contains (one packet, or zero duration) are not
classified. They are counted and reported instead of being called "Normal".
"""

from collections import Counter
from dataclasses import dataclass, field
from statistics import fmean, stdev

from scapy.error import Scapy_Exception
from scapy.layers.inet import IP, TCP, UDP
from scapy.utils import PcapReader

FLOW_TIMEOUT_US = 120_000_000
MAX_PACKETS = 1_000_000


class PcapError(ValueError):
    """The file is not a readable capture, or is too large to process."""


@dataclass
class Packet:
    time_us: int
    src: str
    sport: int
    dst: str
    dport: int
    proto: str
    length: int
    fin: bool = False


@dataclass
class ExtractionResult:
    flows: list[dict] = field(default_factory=list)
    not_classified: Counter = field(default_factory=Counter)   # flows, by reason
    ignored_packets: int = 0                                   # not IPv4 TCP/UDP


class _Flow:
    def __init__(self, first: Packet, continues: "_Flow | None" = None):
        self.first = first
        self.src, self.dst = (continues.src, continues.dst) if continues else (
            (first.src, first.sport), (first.dst, first.dport))
        self.lengths = [first.length]      # CICFlowMeter counts the first packet twice
        self.times = {True: [], False: []}
        self.bytes = {True: 0, False: 0}
        self.last_us = first.time_us
        self.add(first)

    def add(self, pkt: Packet) -> None:
        forward = (pkt.src, pkt.sport) == self.src
        self.lengths.append(pkt.length)
        self.times[forward].append(pkt.time_us)
        self.bytes[forward] += pkt.length
        self.last_us = pkt.time_us

    def features(self) -> dict:
        fwd, bwd = len(self.times[True]), len(self.times[False])
        duration = self.last_us - self.first.time_us
        total_bytes = self.bytes[True] + self.bytes[False]
        return {
            "src_ip": self.src[0],
            "dst_ip": self.dst[0],
            "src_port": self.src[1],
            "dst_port": self.dst[1],
            "proto": self.first.proto,
            "start_time": self.first.time_us / 1e6,
            "flow_duration": duration,
            "pkt_fwd": fwd,
            "pkt_bwd": bwd,
            "bytes_fwd": self.bytes[True],
            "bytes_bwd": self.bytes[False],
            "pkt_len_mean": fmean(self.lengths),
            "pkt_len_std": stdev(self.lengths),
            "pkt_len_max": max(self.lengths),
            "fwd_iat_mean": _mean_gap(self.times[True]),
            "bwd_iat_mean": _mean_gap(self.times[False]),
            "flow_bytes_per_sec": total_bytes * 1e6 / duration,
            "flow_pkts_per_sec": (fwd + bwd) * 1e6 / duration,
            "down_up_ratio": bwd // fwd if fwd else 0,
        }


def _mean_gap(times: list[int]) -> float:
    return (times[-1] - times[0]) / (len(times) - 1) if len(times) > 1 else 0.0


def build_flows(packets: list[Packet]) -> ExtractionResult:
    """Group packets into flows and compute their features."""
    result = ExtractionResult()
    active: dict[tuple, _Flow] = {}

    def finish(flow: _Flow) -> None:
        if len(flow.times[True]) + len(flow.times[False]) < 2:
            result.not_classified["single_packet"] += 1
        elif flow.last_us == flow.first.time_us:
            result.not_classified["zero_duration"] += 1
        else:
            result.flows.append(flow.features())

    for pkt in sorted(packets, key=lambda p: p.time_us):
        ends = sorted([(pkt.src, pkt.sport), (pkt.dst, pkt.dport)])
        key = (pkt.proto, *ends)
        flow = active.get(key)
        if flow is None:
            active[key] = _Flow(pkt)
        elif pkt.time_us - flow.first.time_us > FLOW_TIMEOUT_US:
            finish(flow)
            active[key] = _Flow(pkt, continues=flow)
        else:
            flow.add(pkt)
            if pkt.fin:
                finish(active.pop(key))

    for flow in active.values():
        finish(flow)
    return result


def _payload_length(ip: IP, transport) -> int:
    """
    Transport payload, including Ethernet padding as CICFlowMeter does.
    The IP header is used when the capture stored truncated packets.
    """
    header = (transport.dataofs or 5) * 4 if isinstance(transport, TCP) else 8
    declared = (ip.len or 0) - (ip.ihl or 5) * 4 - header
    return max(len(transport.payload), declared, 0)


def read_packets(path: str) -> tuple[list[Packet], int]:
    """Read IPv4 TCP/UDP packets; also return how many others were ignored."""
    packets, ignored = [], 0
    try:
        # Opened here because Scapy leaves the file open when it is invalid.
        with open(path, "rb") as file, PcapReader(file) as reader:
            for count, raw in enumerate(reader, start=1):
                if count > MAX_PACKETS:
                    raise PcapError(f"Capture has more than {MAX_PACKETS:,} packets")
                ip = raw.getlayer(IP)
                transport = ip and (ip.getlayer(TCP) or ip.getlayer(UDP))
                if not transport:
                    ignored += 1
                    continue
                is_tcp = isinstance(transport, TCP)
                packets.append(Packet(
                    time_us=int(raw.time * 1_000_000),
                    src=ip.src, sport=transport.sport,
                    dst=ip.dst, dport=transport.dport,
                    proto="TCP" if is_tcp else "UDP",
                    length=_payload_length(ip, transport),
                    fin=is_tcp and bool(int(transport.flags) & 0x01),
                ))
    except (Scapy_Exception, EOFError) as exc:
        raise PcapError("File is not a readable packet capture") from exc
    return packets, ignored


def extract_flows(path: str) -> ExtractionResult:
    """Main entry point: capture file in, model-ready flows out."""
    packets, ignored = read_packets(path)
    result = build_flows(packets)
    result.ignored_packets = ignored
    return result
