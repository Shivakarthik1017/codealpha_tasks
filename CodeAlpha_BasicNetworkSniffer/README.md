# CodeAlpha Basic Network Sniffer

A production-quality Python network packet sniffer for real-time packet capture, analysis, and logging. Built with Scapy, this tool provides colorized terminal output, CSV logging, and comprehensive protocol support.

## Features

- **Real-time Packet Capture** - Live network traffic monitoring
- **Protocol Support** - TCP, UDP, ICMP, ARP, DNS, HTTP
- **Colorized Output** - Protocol-specific colors for easy identification
- **CSV Logging** - Every packet saved to `packets.csv` for analysis
- **Packet Statistics** - Real-time protocol distribution and byte counts
- **Payload Preview** - Hex dump and ASCII preview of packet contents
- **Graceful Shutdown** - Clean exit with Ctrl+C
- **Modular Design** - Well-structured, maintainable codebase
- **Cross-Platform** - Windows, Linux, macOS

## Installation

### Prerequisites

- Python 3.12 or higher
- Administrator/root privileges (required for packet capture)
- Npcap (Windows) or libpcap (Linux/macOS)

### Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/CodeAlpha_BasicNetworkSniffer.git
cd CodeAlpha_BasicNetworkSniffer

# Create virtual environment (recommended)
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Windows Npcap Installation

1. Download Npcap from: https://npcap.com/
2. Install with "WinPcap API-compatible Mode" enabled
3. Restart your computer

## Usage

```bash
# Run with administrator/root privileges

# Interactive capture (Ctrl+C to stop)
python main.py

# Capture specific number of packets
python main.py --count 100

# Capture for a duration
python main.py --timeout 60

# Specify network interface
python main.py --interface eth0

# Custom output file
python main.py --output my_capture.csv

# Show help
python main.py --help
```

### Example Output

```
╔══════════════════════════════════════════════════════╗
║         CodeAlpha - Basic Network Sniffer             ║
║         Real-time Packet Capture & Analysis           ║
╚══════════════════════════════════════════════════════╝

[✓] Starting packet capture...
[INFO] CSV output: C:\Users\...\packets.csv
[INFO] Press Ctrl+C to stop capture

19:20:30.123 | 192.168.1.1     → 192.168.1.100  | TCP    | 443  → 54876 | 142   bytes
19:20:30.456 | 192.168.1.100   → 8.8.8.8        | UDP    | 54877→ 53    | 87    bytes | DNS Query: www.google.com
19:20:30.789 | 192.168.1.1     → 192.168.1.100  | HTTP   | 80   → 54878 | 512   bytes | GET /index.html HTTP/1.1
19:20:31.012 | 10.0.0.1        → 10.0.0.2       | ICMP   | N/A  → N/A   | 64    bytes | Type=8 Code=0
19:20:31.234 | 192.168.1.100   → 192.168.1.255  | ARP    | N/A  → N/A   | 42    bytes | Who has 192.168.1.1?
```

## Project Structure

```
CodeAlpha_BasicNetworkSniffer/
├── main.py                    # Entry point
├── requirements.txt           # Dependencies
├── LICENSE                    # MIT License
├── .gitignore                 # Git ignore rules
├── README.md                  # This file
├── src/
│   ├── __init__.py           # Package init
│   ├── color_output.py       # Terminal color formatting
│   ├── packet_handler.py     # Packet parsing & protocol detection
│   ├── csv_writer.py         # CSV file writing
│   ├── statistics.py         # Packet statistics tracking
│   └── sniffer.py            # Core sniffing engine
├── docs/                      # Documentation
├── screenshots/               # Screenshots
└── sample_output/             # Sample capture files
    └── sample_capture.csv
```

## Screenshots

*Screenshots will be added here after running the tool.*

## Protocol Support Details

| Protocol | Detection Method | Displayed Info |
|----------|-----------------|----------------|
| **TCP** | Layer 4 protocol | Source/Dest IP, Ports, Flags, Payload |
| **UDP** | Layer 4 protocol | Source/Dest IP, Ports, Payload |
| **ICMP** | Layer 3 protocol | Type, Code, Echo Request/Reply |
| **ARP** | Layer 2 protocol | Sender/Target IP & MAC |
| **DNS** | UDP port 53 | Query names, Response IPs |
| **HTTP** | TCP ports 80/8080/8000 | Method, Path, Headers |

## Learning Outcomes

- Understanding network packet structure and protocols
- Hands-on experience with Scapy packet manipulation library
- Real-time packet capture and analysis techniques
- Protocol identification and parsing
- CSV data logging and statistics computation
- Signal handling for graceful application shutdown
- Modular Python project architecture
- Cross-platform network programming considerations

## Security & Ethical Use

This tool is intended for:
- Educational purposes
- Network troubleshooting
- Security research on your own network
- Authorized penetration testing

**Do not use this tool on networks you do not own or have explicit permission to monitor.**

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Author

**CodeAlpha Cybersecurity Intern**
- GitHub: [@yourusername](https://github.com/yourusername)
- Project: CodeAlpha Cybersecurity Internship