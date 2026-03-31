# OpenVPN Selective Bypass Autopilot

Automation toolkit for maintaining selective bypass routes in OpenVPN deployments.

The project:
- resolves known domains into IPv4/IPv6
- groups them into service categories
- rebuilds client-specific CCD route files
- learns candidate domains over time
- captures short traffic samples from connected VPN clients
- promotes trusted observed IPs into categories
- runs periodic sync and housekeeping via systemd timers

## Target platform

- Ubuntu 24.04 LTS
- Python 3.12+
- OpenVPN 2.6+
- systemd

## Installation model

This project is designed to run on top of an already installed OpenVPN server.

Recommended OpenVPN bootstrap:
- https://github.com/angristan/openvpn-install

## What this repository does not include

This repository must not contain:
- private keys
- certificates
- `.ovpn` client profiles
- production CCD files
- production logs and state
- live client names or VPN status logs

## Quick start

1. Provision a VPS.
2. Install OpenVPN.
3. Clone this repository.
4. Run:

```bash
sudo bash install.sh
