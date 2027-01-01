# ARP Monitor 🔍

A small desktop tool that tells you when a new device shows up on your network.

This is my first cybersecurity mini project. I wanted to understand how devices announce themselves on a local network, and ARP turned out to be a great place to start.

## What it does

- Captures ARP packets and reads the MAC address in each one
- Compares it with your saved whitelist and blacklist
- Pops up an alert for a new device, with its IP address, computer name and vendor
- Lets you filter the list, and clear the screen after stopping a scan

## How it works

Devices use ARP to ask “who has this IP address?” on the local network. Those messages include the sender’s MAC address. The tool listens for them with Scapy and checks each MAC against `devices.json`.

## Getting started

You need Python 3 with Tkinter.

```bash
pip install -r requirements.txt
```

**Windows:** install [Npcap](https://npcap.com), then run this from an Administrator terminal:

```bash
python arp_monitor.py
```

**Linux:**

```bash
sudo python3 arp_monitor.py
```

Pick your network interface and click **Start**.

## Filters

| Filter | Shows |
|---|---|
| `apple` | any column containing “apple” |
| `ip:192.168.1.` | matching IP addresses |
| `vendor:intel name:laptop` | rows matching both |

## Limitations

- Blacklisting only raises an alert. It does not block the device.
- It sees only ARP traffic that reaches your computer.
- MAC addresses can be spoofed or randomized, so they don’t prove identity.

## Ideas for later

- Active network scan
- Import a MAC list from CSV
- ARP spoofing detection

## A note on responsible use

Use this only on networks you own or have permission to monitor.
