# Context-Aware Intrusion Detection & Automated Response System

This repository contains a lightweight, context-aware Intrusion Detection and Prevention System (IDPS) designed to integrate with an IDS (like Suricata or Snort) and automatically block malicious actors on a pfSense firewall.

## Features Added (Better & More Effective Design)
Instead of a static script, this version introduces a **Context Engine**. It doesn't just blindly block every alert; it evaluates:
1. **Frequency Analysis:** Only blocks if an attacker generates X alerts within Y seconds.
2. **Severity Context:** Immediately blocks high-severity attacks (bypassing the frequency threshold).
3. **Automated pfSense Integration:** Automatically SSHes into pfSense and uses `easyrule` to dynamically update the firewall rules to block the attacker on the WAN interface.

## Prerequisites
- **Ubuntu VM:** Runs this Python script and hosts the IDS (or receives syslogs).
- **pfSense VM:** Acts as the network gateway/firewall.
- **Kali Linux VM:** Used for generating test attacks.

## Setup Instructions

### 1. pfSense Setup
1. Ensure pfSense has SSH enabled (`System > Advanced > Secure Shell`).
2. Generate an SSH key on your Ubuntu VM (`ssh-keygen`).
3. Copy the public key to the pfSense `admin` user to allow passwordless SSH login.
4. Note your pfSense IP address and update the `PFSENSE_IP` variable in `automated_response.py`.

### 2. Ubuntu Server Setup
1. Install an IDS like Suricata: `sudo apt update && sudo apt install suricata -y`.
2. Configure Suricata to output Eve JSON logs (usually enabled by default at `/var/log/suricata/eve.json`).
3. Clone this repository onto the Ubuntu VM.
4. Ensure the Python script has access to read the log file.

### 3. Running the System
```bash
python3 automated_response.py
```
*The script will listen for Suricata alerts. Once the context engine flags an IP as malicious, it will instantly add an easyrule block on pfSense.*
