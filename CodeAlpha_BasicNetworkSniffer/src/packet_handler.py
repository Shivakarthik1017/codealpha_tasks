"""
Packet Handler Module - Handles packet parsing, protocol identification, and data extraction.
Copyright (c) 2026 CodeAlpha Cybersecurity Intern
"""

import struct
import time
from datetime import datetime
from typing import Any


class PacketInfo:
    """Data class representing parsed packet information."""

    def __init__(
        self,
        timestamp: str,
        src_ip: str,
        dst_ip: str,
        protocol: str,
        src_port: int | str,
        dst_port: int | str,
        length: int,
        payload_preview: str,
        raw_data: bytes = b"",
    ) -> None:
        """Initialize PacketInfo.

        Args:
            timestamp: Packet capture time
            src_ip: Source IP address
            dst_ip: Destination IP address
            protocol: Protocol name (TCP, UDP, ICMP, ARP, DNS, HTTP, OTHER)
            src_port: Source port number or N/A
            dst_port: Destination port number or N/A
            length: Total packet length in bytes
            payload_preview: Hex/ASCII preview of payload
            raw_data: Raw packet bytes
        """
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol
        self.src_port = src_port
        self.dst_port = dst_port
        self.length = length
        self.payload_preview = payload_preview
        self.raw_data = raw_data

    def to_csv_row(self) -> dict:
        """Convert packet info to CSV-compatible dictionary.

        Returns:
            Dictionary with CSV column values
        """
        return {
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "length": self.length,
            "payload_preview": self.payload_preview.replace(",", ";").replace("\n", " "),
        }


class PacketHandler:
    """Handles parsing of captured packets and extraction of packet information."""

    # Well-known port mappings
    HTTP_PORTS = {80, 8080, 8000}
    HTTPS_PORTS = {443, 8443}
    DNS_PORT = 53

    @staticmethod
    def get_timestamp() -> str:
        """Get current timestamp formatted for display.

        Returns:
            Formatted timestamp string
        """
        return datetime.now().strftime("%H:%M:%S.%f")[:-3]

    @staticmethod
    def get_iso_timestamp() -> str:
        """Get ISO 8601 formatted timestamp.

        Returns:
            ISO 8601 timestamp string
        """
        return datetime.now().isoformat()

    @staticmethod
    def get_protocol(packet: Any) -> str:
        """Identify the protocol of a packet.

        Args:
            packet: Scapy packet object

        Returns:
            Protocol name string
        """
        if packet.haslayer("ARP"):
            return "ARP"
        if packet.haslayer("ICMP"):
            return "ICMP"
        if packet.haslayer("TCP"):
            # Check for HTTP based on port
            if packet.haslayer("TCP"):
                sport = packet["TCP"].sport
                dport = packet["TCP"].dport
                if sport in PacketHandler.HTTP_PORTS or dport in PacketHandler.HTTP_PORTS:
                    # Check for HTTP payload
                    if packet.haslayer("Raw"):
                        try:
                            payload = packet["Raw"].load.decode("utf-8", errors="ignore")
                            if payload.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "HTTP/")):
                                return "HTTP"
                        except Exception:
                            pass
            return "TCP"
        if packet.haslayer("UDP"):
            sport = packet["UDP"].sport
            dport = packet["UDP"].dport
            if sport == PacketHandler.DNS_PORT or dport == PacketHandler.DNS_PORT:
                return "DNS"
            return "UDP"
        return "OTHER"

    @staticmethod
    def extract_info(packet: Any) -> PacketInfo:
        """Extract comprehensive information from a packet.

        Args:
            packet: Scapy packet object

        Returns:
            PacketInfo object with extracted data
        """
        timestamp = PacketHandler.get_iso_timestamp()
        protocol = PacketHandler.get_protocol(packet)
        length = len(packet)
        src_ip = "N/A"
        dst_ip = "N/A"
        src_port = "N/A"
        dst_port = "N/A"
        payload_preview = ""
        raw_data = bytes(packet)

        # Extract IP layer info
        if packet.haslayer("IP"):
            src_ip = packet["IP"].src
            dst_ip = packet["IP"].dst

        # Extract ARP info
        if protocol == "ARP":
            src_ip = packet["ARP"].psrc
            dst_ip = packet["ARP"].pdst
            return PacketInfo(timestamp, src_ip, dst_ip, protocol, "N/A", "N/A", length, payload_preview, raw_data)

        # Extract TCP info
        if packet.haslayer("TCP"):
            tcp_layer = packet["TCP"]
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport

            # Extract HTTP payload
            if protocol == "HTTP" and packet.haslayer("Raw"):
                try:
                    payload = packet["Raw"].load.decode("utf-8", errors="ignore")
                    payload_preview = payload[:100].replace("\r\n", " | ").replace("\n", " | ")
                except Exception:
                    payload_preview = ""

            # Regular TCP payload preview
            if not payload_preview and packet.haslayer("Raw"):
                raw_bytes = packet["Raw"].load[:50]
                payload_preview = PacketHandler.format_payload_hex(raw_bytes)

            return PacketInfo(timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length, payload_preview, raw_data)

        # Extract UDP info
        if packet.haslayer("UDP"):
            udp_layer = packet["UDP"]
            src_port = udp_layer.sport
            dst_port = udp_layer.dport

            # Extract DNS info
            if protocol == "DNS" and packet.haslayer("DNS"):
                dns_layer = packet["DNS"]
                queries = []
                if dns_layer.qd:
                    for q in dns_layer.qd:
                        try:
                            queries.append(q.qname.decode("utf-8", errors="ignore"))
                        except Exception:
                            queries.append(str(q.qname))
                payload_preview = f"DNS Query: {', '.join(queries)}" if queries else "DNS Response"

            # Regular UDP payload preview
            if not payload_preview and packet.haslayer("Raw"):
                raw_bytes = packet["Raw"].load[:50]
                payload_preview = PacketHandler.format_payload_hex(raw_bytes)

            return PacketInfo(timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length, payload_preview, raw_data)

        # Extract ICMP info
        if protocol == "ICMP":
            icmp_type = packet["ICMP"].type
            icmp_code = packet["ICMP"].code
            payload_preview = f"Type={icmp_type} Code={icmp_code}"

            if packet.haslayer("Raw"):
                raw_bytes = packet["Raw"].load[:30]
                payload_preview += f" | {PacketHandler.format_payload_hex(raw_bytes)}"

            return PacketInfo(timestamp, src_ip, dst_ip, protocol, "N/A", "N/A", length, payload_preview, raw_data)

        # Fallback for OTHER protocols
        if packet.haslayer("Raw"):
            raw_bytes = packet["Raw"].load[:50]
            payload_preview = PacketHandler.format_payload_hex(raw_bytes)

        return PacketInfo(timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length, payload_preview, raw_data)

    @staticmethod
    def format_payload_hex(data: bytes) -> str:
        """Format raw bytes as hex string with ASCII preview.

        Args:
            data: Raw bytes to format

        Returns:
            Formatted hex string with ASCII representation
        """
        if not data:
            return ""

        hex_part = " ".join(f"{b:02x}" for b in data[:20])
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:20])
        return f"{hex_part}  [{ascii_part}]"