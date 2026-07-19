"""
Statistics Module - Tracks and computes packet capture statistics.
Copyright (c) 2026 CodeAlpha Cybersecurity Intern
"""

import threading
from collections import defaultdict
from typing import Dict


class PacketStatistics:
    """Tracks real-time statistics for captured packets."""

    def __init__(self) -> None:
        """Initialize packet statistics tracker."""
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        """Reset all statistics to zero."""
        with self.lock:
            self.counts: Dict[str, int] = defaultdict(int)
            self.total_bytes = 0
            self.total_packets = 0

    def update(self, protocol: str, packet_length: int) -> None:
        """Update statistics with a new packet.

        Args:
            protocol: Protocol name (TCP, UDP, ICMP, ARP, DNS, HTTP, OTHER)
            packet_length: Length of the packet in bytes
        """
        with self.lock:
            self.counts[protocol.upper()] += 1
            self.total_bytes += packet_length
            self.total_packets += 1

    def get_stats(self) -> Dict:
        """Get current snapshot of statistics.

        Returns:
            Dictionary containing all statistics
        """
        with self.lock:
            stats = {
                "total": self.total_packets,
                "total_bytes": self.total_bytes,
                "TCP": self.counts.get("TCP", 0),
                "UDP": self.counts.get("UDP", 0),
                "ICMP": self.counts.get("ICMP", 0),
                "ARP": self.counts.get("ARP", 0),
                "DNS": self.counts.get("DNS", 0),
                "HTTP": self.counts.get("HTTP", 0),
                "OTHER": self.counts.get("OTHER", 0),
            }
            return stats

    def get_summary(self) -> str:
        """Get a human-readable summary string.

        Returns:
            Formatted summary string
        """
        stats = self.get_stats()
        total = stats["total"]
        if total == 0:
            return "No packets captured yet."

        tcp_pct = (stats["TCP"] / total * 100) if total > 0 else 0
        udp_pct = (stats["UDP"] / total * 100) if total > 0 else 0
        other_pct = ((stats["ICMP"] + stats["ARP"] + stats["DNS"] + stats["HTTP"] + stats["OTHER"]) / total * 100) if total > 0 else 0

        return (
            f"Total: {total} packets, {self.total_bytes} bytes | "
            f"TCP: {stats['TCP']} ({tcp_pct:.1f}%) | "
            f"UDP: {stats['UDP']} ({udp_pct:.1f}%) | "
            f"Other: {other_pct:.1f}%"
        )