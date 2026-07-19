"""
Color Output Module - Provides colored terminal output using Colorama.
Copyright (c) 2026 CodeAlpha Cybersecurity Intern
"""

from colorama import Fore, Style, init

# Initialize colorama for Windows support
init(autoreset=True)


class Colors:
    """ANSI color codes for terminal output."""
    RED = Fore.RED
    GREEN = Fore.GREEN
    YELLOW = Fore.YELLOW
    BLUE = Fore.BLUE
    MAGENTA = Fore.MAGENTA
    CYAN = Fore.CYAN
    WHITE = Fore.WHITE
    RESET = Style.RESET_ALL
    BRIGHT = Style.BRIGHT
    DIM = Style.DIM


def colorize(text: str, color: str, bright: bool = False) -> str:
    """Wrap text with color codes.

    Args:
        text: The text to colorize
        color: Color constant from Colors class
        bright: Whether to use bright style

    Returns:
        Colorized string
    """
    prefix = Colors.BRIGHT if bright else ""
    return f"{prefix}{color}{text}{Colors.RESET}"


def print_banner() -> None:
    """Print the application banner."""
    banner = f"""
{Colors.CYAN}{Colors.BRIGHT}╔══════════════════════════════════════════════════════╗
║         CodeAlpha - Basic Network Sniffer             ║
║         Real-time Packet Capture & Analysis           ║
╚══════════════════════════════════════════════════════╝{Colors.RESET}
    """
    print(banner)


def print_protocol_color(protocol: str) -> str:
    """Return colored protocol string.

    Args:
        protocol: Protocol name (TCP, UDP, ICMP, ARP, DNS, HTTP)

    Returns:
        Colorized protocol string
    """
    colors = {
        "TCP": Colors.GREEN,
        "UDP": Colors.BLUE,
        "ICMP": Colors.YELLOW,
        "ARP": Colors.MAGENTA,
        "DNS": Colors.CYAN,
        "HTTP": Colors.GREEN,
        "OTHER": Colors.WHITE,
    }
    color = colors.get(protocol.upper(), Colors.WHITE)
    return f"{color}{Colors.BRIGHT}{protocol.upper():<6}{Colors.RESET}"


def print_packet_summary(
    timestamp: str,
    src_ip: str,
    dst_ip: str,
    protocol: str,
    src_port: int | str,
    dst_port: int | str,
    length: int,
    payload_preview: str = "",
) -> None:
    """Print a formatted packet summary line.

    Args:
        timestamp: Packet capture timestamp
        src_ip: Source IP address
        dst_ip: Destination IP address
        protocol: Protocol name
        src_port: Source port number
        dst_port: Destination port number
        length: Packet length in bytes
        payload_preview: First bytes of payload as hex/ascii
    """
    proto_colored = print_protocol_color(protocol)

    line = (
        f"{Colors.DIM}{timestamp}{Colors.RESET} | "
        f"{Colors.GREEN}{src_ip:<15}{Colors.RESET} → "
        f"{Colors.RED}{dst_ip:<15}{Colors.RESET} | "
        f"{proto_colored} | "
        f"{Colors.YELLOW}{str(src_port):<5}{Colors.RESET} → "
        f"{Colors.YELLOW}{str(dst_port):<5}{Colors.RESET} | "
        f"{Colors.WHITE}{length:<6}{Colors.RESET} bytes"
    )

    if payload_preview:
        line += f" | {Colors.CYAN}{payload_preview[:50]}{Colors.RESET}"

    print(line)


def print_stats(stats: dict) -> None:
    """Print packet statistics in a formatted box.

    Args:
        stats: Dictionary containing packet statistics
    """
    print(f"\n{Colors.BRIGHT}{Colors.CYAN}═══ Packet Statistics ═══{Colors.RESET}")
    print(f"{Colors.WHITE}Total Packets:     {Colors.BRIGHT}{stats.get('total', 0)}{Colors.RESET}")
    print(f"{Colors.GREEN}TCP:               {stats.get('TCP', 0)}{Colors.RESET}")
    print(f"{Colors.BLUE}UDP:               {stats.get('UDP', 0)}{Colors.RESET}")
    print(f"{Colors.YELLOW}ICMP:              {stats.get('ICMP', 0)}{Colors.RESET}")
    print(f"{Colors.MAGENTA}ARP:               {stats.get('ARP', 0)}{Colors.RESET}")
    print(f"{Colors.CYAN}DNS:               {stats.get('DNS', 0)}{Colors.RESET}")
    print(f"{Colors.WHITE}HTTP:              {stats.get('HTTP', 0)}{Colors.RESET}")
    print(f"{Colors.DIM}Other:             {stats.get('OTHER', 0)}{Colors.RESET}")
    print(f"{Colors.GREEN}Total Data Captured: {stats.get('total_bytes', 0)} bytes{Colors.RESET}")
    print(f"{Colors.CYAN}{'═' * 35}{Colors.RESET}\n")


def print_status(message: str, status: str = "info") -> None:
    """Print a status message with colored prefix.

    Args:
        message: Status message to display
        status: Type of status - 'info', 'success', 'warning', 'error'
    """
    prefixes = {
        "info": f"{Colors.BLUE}[INFO]{Colors.RESET}",
        "success": f"{Colors.GREEN}[✓]{Colors.RESET}",
        "warning": f"{Colors.YELLOW}[!]{Colors.RESET}",
        "error": f"{Colors.RED}[✗]{Colors.RESET}",
    }
    prefix = prefixes.get(status, prefixes["info"])
    print(f"{prefix} {message}")