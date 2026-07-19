#!/usr/bin/env python3
"""
CodeAlpha_BasicNetworkSniffer - Main Entry Point
A production-quality network packet sniffer with real-time analysis.

Usage:
    python main.py                    # Start interactive sniffer
    python main.py --count 50         # Capture 50 packets
    python main.py --timeout 30       # Capture for 30 seconds
    python main.py --interface eth0   # Use specific interface
    python main.py --help             # Show help

Copyright (c) 2026 CodeAlpha Cybersecurity Intern
Licensed under MIT License
"""

import argparse
import sys
from typing import Optional

from src.color_output import (
    print_banner,
    print_status,
    print_packet_summary,
    print_stats,
)
from src.sniffer import SnifferEngine


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments.

    Returns:
        Parsed argument namespace
    """
    parser = argparse.ArgumentParser(
        description="CodeAlpha Basic Network Sniffer - Real-time Packet Capture & Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                         # Interactive capture (Ctrl+C to stop)
  python main.py --count 100             # Capture exactly 100 packets
  python main.py --timeout 60            # Capture for 60 seconds
  python main.py --interface eth0        # Capture on specific interface
  python main.py --output capture.csv    # Custom CSV output path
        """,
    )

    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = unlimited, default: 0)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Capture timeout in seconds (default: no timeout)",
    )
    parser.add_argument(
        "--interface",
        "-i",
        type=str,
        default=None,
        help="Network interface to sniff on (default: system default)",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        default="packets.csv",
        help="Output CSV file path (default: packets.csv)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="CodeAlpha Basic Network Sniffer v1.0.0",
        help="Show version and exit",
    )

    return parser.parse_args()


def packet_callback(packet_info) -> None:
    """Callback function for displaying each captured packet.

    Args:
        packet_info: PacketInfo object with parsed packet data
    """
    from src.color_output import print_packet_summary

    print_packet_summary(
        timestamp=packet_info.timestamp.split("T")[1][:12]
        if "T" in packet_info.timestamp
        else packet_info.timestamp,
        src_ip=packet_info.src_ip,
        dst_ip=packet_info.dst_ip,
        protocol=packet_info.protocol,
        src_port=packet_info.src_port,
        dst_port=packet_info.dst_port,
        length=packet_info.length,
        payload_preview=packet_info.payload_preview,
    )


def main() -> None:
    """Main entry point for the network sniffer."""
    args = parse_arguments()

    try:
        # Create sniffer engine with callback for display
        engine = SnifferEngine(
            packet_callback=packet_callback,
            csv_file=args.output,
            interface=args.interface,
        )

        # Start capturing
        engine.start(
            packet_count=args.count,
            timeout=args.timeout,
        )

    except PermissionError:
        print_status(
            "Permission denied! Administrator/root privileges required.",
            "error",
        )
        print_status(
            "On Windows: Run Command Prompt as Administrator",
            "info",
        )
        print_status(
            "On Linux/Mac: Use sudo python main.py",
            "info",
        )
        sys.exit(1)
    except KeyboardInterrupt:
        print_status("Capture interrupted by user", "warning")
    except Exception as e:
        print_status(f"Unexpected error: {e}", "error")
        sys.exit(1)


if __name__ == "__main__":
    main()