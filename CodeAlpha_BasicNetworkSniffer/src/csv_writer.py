"""
CSV Writer Module - Handles writing captured packets to CSV file.
Copyright (c) 2026 CodeAlpha Cybersecurity Intern
"""

import csv
import os
from datetime import datetime
from pathlib import Path
from typing import List

from src.packet_handler import PacketInfo


class CsvPacketWriter:
    """Writes captured packet data to CSV file with proper formatting."""

    CSV_HEADERS = [
        "timestamp",
        "src_ip",
        "dst_ip",
        "protocol",
        "src_port",
        "dst_port",
        "length",
        "payload_preview",
    ]

    def __init__(self, filepath: str = "packets.csv") -> None:
        """Initialize CSV writer.

        Args:
            filepath: Path to the CSV output file
        """
        self.filepath = Path(filepath)
        self.packet_count = 0
        self._initialize_file()

    def _initialize_file(self) -> None:
        """Create CSV file with headers if it doesn't exist."""
        try:
            file_exists = self.filepath.exists()
            with open(self.filepath, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                if not file_exists or self.filepath.stat().st_size == 0:
                    writer.writerow(self.CSV_HEADERS)
        except IOError as e:
            raise IOError(f"Failed to initialize CSV file: {e}") from e

    def write_packet(self, packet_info: PacketInfo) -> None:
        """Write a single packet to CSV.

        Args:
            packet_info: PacketInfo object containing packet data
        """
        try:
            row = packet_info.to_csv_row()
            with open(self.filepath, "a", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=self.CSV_HEADERS)
                writer.writerow(row)
            self.packet_count += 1
        except IOError as e:
            print(f"[ERROR] Failed to write packet to CSV: {e}")

    def write_batch(self, packets: List[PacketInfo]) -> None:
        """Write multiple packets to CSV in batch.

        Args:
            packets: List of PacketInfo objects
        """
        try:
            with open(self.filepath, "a", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=self.CSV_HEADERS)
                for packet in packets:
                    writer.writerow(packet.to_csv_row())
                self.packet_count += len(packets)
        except IOError as e:
            print(f"[ERROR] Failed to write batch to CSV: {e}")

    def get_statistics(self) -> dict:
        """Get statistics about captured packets from CSV.

        Returns:
            Dictionary containing CSV statistics
        """
        try:
            if not self.filepath.exists():
                return {"total_csv_packets": 0, "file_size_bytes": 0}

            with open(self.filepath, "r", encoding="utf-8") as f:
                row_count = sum(1 for _ in f) - 1  # Subtract header

            return {
                "total_csv_packets": max(0, row_count),
                "file_size_bytes": self.filepath.stat().st_size,
                "file_path": str(self.filepath.absolute()),
            }
        except Exception as e:
            return {"error": str(e)}

    def get_file_path(self) -> str:
        """Get the absolute path of the CSV file.

        Returns:
            Absolute path string
        """
        return str(self.filepath.absolute())