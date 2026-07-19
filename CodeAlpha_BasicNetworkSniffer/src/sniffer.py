"""
Sniffer Engine Module - Core packet capturing engine using Scapy.
Copyright (c) 2026 CodeAlpha Cybersecurity Intern
"""

import signal
import sys
import threading
from typing import Callable, Optional

from scapy.all import sniff, conf

from src.color_output import print_status, print_banner
from src.packet_handler import PacketHandler, PacketInfo
from src.csv_writer import CsvPacketWriter
from src.statistics import PacketStatistics


class SnifferEngine:
    """Core packet sniffing engine with graceful shutdown support."""

    def __init__(
        self,
        packet_callback: Optional[Callable] = None,
        csv_file: str = "packets.csv",
        interface: Optional[str] = None,
    ) -> None:
        """Initialize the sniffer engine.

        Args:
            packet_callback: Optional callback for each captured packet
            csv_file: Path to CSV output file
            interface: Network interface to sniff on (None for default)
        """
        self.packet_handler = PacketHandler()
        self.csv_writer = CsvPacketWriter(csv_file)
        self.stats = PacketStatistics()
        self.interface = interface
        self.running = False
        self.packet_callback = packet_callback
        self.sniff_thread: Optional[threading.Thread] = None

        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    def _signal_handler(self, signum: int, frame) -> None:
        """Handle shutdown signals gracefully.

        Args:
            signum: Signal number
            frame: Current stack frame (unused)
        """
        print()
        print_status("Received shutdown signal. Stopping capture...", "warning")
        self.stop()

    def _process_packet(self, packet) -> None:
        """Process a single captured packet.

        Args:
            packet: Scapy packet object
        """
        try:
            # Extract packet information
            packet_info = self.packet_handler.extract_info(packet)

            # Update statistics
            self.stats.update(packet_info.protocol, packet_info.length)

            # Write to CSV
            self.csv_writer.write_packet(packet_info)

            # Call external callback if provided
            if self.packet_callback:
                self.packet_callback(packet_info)

        except Exception as e:
            print_status(f"Error processing packet: {e}", "error")

    def start(self, packet_count: int = 0, timeout: Optional[int] = None) -> None:
        """Start packet capture.

        Args:
            packet_count: Number of packets to capture (0 = infinite)
            timeout: Capture timeout in seconds (None = no timeout)
        """
        if self.running:
            print_status("Sniffer is already running", "warning")
            return

        self.running = True
        print_banner()
        print_status(f"Starting packet capture...", "success")
        print_status(f"CSV output: {self.csv_writer.get_file_path()}", "info")
        print_status("Press Ctrl+C to stop capture", "info")
        print()

        try:
            # Run sniff in a thread to allow graceful shutdown
            self.sniff_thread = threading.Thread(
                target=self._run_sniff,
                args=(packet_count, timeout),
                daemon=True,
            )
            self.sniff_thread.start()
            self.sniff_thread.join()

        except Exception as e:
            print_status(f"Fatal error during capture: {e}", "error")
        finally:
            self.running = False
            self._print_final_summary()

    def _run_sniff(self, packet_count: int, timeout: Optional[int]) -> None:
        """Run the Scapy sniff loop.

        Args:
            packet_count: Number of packets to capture
            timeout: Capture timeout
        """
        try:
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                store=False,
                count=packet_count if packet_count > 0 else 0,
                timeout=timeout,
                stop_filter=lambda x: not self.running,
            )
        except PermissionError:
            print_status(
                "Permission denied! Run as administrator/root for packet capture.",
                "error",
            )
        except Exception as e:
            print_status(f"Sniff error: {e}", "error")

    def stop(self) -> None:
        """Stop packet capture gracefully."""
        self.running = False
        print_status("Capture stopping...", "info")

    def _print_final_summary(self) -> None:
        """Print final capture summary."""
        stats = self.stats.get_stats()
        csv_stats = self.csv_writer.get_statistics()

        print()
        print_status("Capture session ended", "info")
        print_status(f"Packets captured: {stats['total']}", "success")
        print_status(f"CSV file: {csv_stats.get('file_path', 'N/A')}", "info")

        from src.color_output import print_stats
        print_stats(stats)