# Network Monitor - Assignment 2

A Linux-based network packet capture, dissection, filtering, and replay system using raw sockets.

## Requirements

- **OS**: Linux (Ubuntu/Debian recommended)
- **Permissions**: Root access (raw sockets)
- **Compiler**: g++ with C++11 support
- **Network Interface**: Active interface (eth0, wlan0, enp0s3, etc.)

## Installation

```bash
# Compile the program
g++ -std=c++11 -Wall -Wextra test.cpp -o network_monitor

# Run with root privileges
sudo ./network_monitor [interface]
```

## Usage Examples

```bash
# Use default interface (eth0)
sudo ./network_monitor

# Specify custom interface
sudo ./network_monitor wlan0
sudo ./network_monitor enp0s3
```

## Features

### 1. **Continuous Packet Capture**
- Captures live network traffic for 60 seconds
- Uses raw AF_PACKET sockets
- Supports both IPv4 and IPv6

### 2. **Layer-by-Layer Dissection**
- Parses 5 protocol layers: Ethernet, IPv4, IPv6, TCP, UDP
- Uses custom Stack data structure (LIFO)
- Extracts IPs, ports, and protocol information

### 3. **Packet Filtering**
- Filter by source/destination IP addresses
- Automatic oversized packet handling (>1500 bytes)
- Skips oversized packets when limit exceeded (>10)

### 4. **Replay with Error Handling**
- Replays filtered packets back to network
- Up to 2 retry attempts on failure
- Failed packets moved to backup queue
- Estimated delay simulation based on packet size

### 5. **Display Functions**
- Current packet list (IDs, timestamps, IPs, sizes)
- Dissected layers for selected packets
- Filtered packets with estimated delays
- System state overview

## Architecture

```
┌─────────────────┐
│ Capture Engine  │ ──> Raw Socket (AF_PACKET)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Packet Manager  │ ──> Queue (FIFO)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│   Dissector     │ ──> Stack (LIFO) for layer parsing
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│   Controller    │ ──> Filter → Replay → Backup
└─────────────────┘
```

## Data Structures

- **Queue (FIFO)**: Node-based linked list for packet management
- **Stack (LIFO)**: Node-based linked list for protocol layer dissection
- **No external libraries**: Custom implementations, no std::vector

## Test Cases

The program runs 4 automated test cases:

1. **Capture Test**: 60-second continuous capture
2. **Dissection Test**: Parse all captured packets
3. **Filtering Test**: Filter by IP addresses
4. **Replay Test**: Replay with retry mechanism

## Configuration

Edit these constants in `test.cpp`:

```cpp
#define DEFAULT_INTERFACE "eth0"
#define REPLAY_RETRIES 2
#define OVERSIZE_THRESHOLD 1500
#define OVERSIZE_COUNT_LIMIT 10
```

## Troubleshooting

**"Failed to open raw socket"**
- Run with `sudo` or as root user

**"SIOCGIFINDEX error"**
- Interface name is incorrect
- Check available interfaces: `ip link show`

**No packets captured**
- Interface may be down: `sudo ip link set [interface] up`
- Check if interface has traffic: `ping google.com` in another terminal

## Output Example

```
>>> TEST CASE 1: Capture continuously for 60 seconds <<<
[CAP] Captured packet id=1 len=66
[CAP] Captured packet id=2 len=1514
...
Capture complete. Total packets: 559

>>> TEST CASE 2: Dissect captured packets <<<
[DISSECT] id=1 src=192.168.1.100 dst=8.8.8.8 len=66 protocol=17
...

>>> TEST CASE 3: Filter packets by specific IPs <<<
[FILTER] Packet id=5 MATCHED (delay=1 ms, size=1514 bytes)
...

>>> TEST CASE 4: Replay filtered packets <<<
[REPLAY] id=5 SUCCESS on attempt 0 (size=1514, delay=1 ms)
...
```

## License

Educational use only - Assignment 2 submission.

## Author
Iqra Nisar
Network Monitor System - October 2025
