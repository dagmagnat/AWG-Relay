[Русский](README.md) · [**English**](README.en.md)

<p align="center"><img src="assets/awg-relay-banner.png" alt="AWG-Relay" width="1000"></p>

# AWG-Relay

AmneziaWG UDP forwarding from one VPS to another, with multiple destinations, scoped NAT, diagnostics and configuration import/export. Client keys and AWG settings remain on the existing backend. Only the client's Endpoint changes to the entry VPS.

## Installation

Debian 12/13 or Ubuntu 22.04/24.04, root, systemd and IPv4. Review the installer before running it.

```bash
curl -fL https://github.com/dagmagnat/AWG-Relay/releases/download/v1.0.1/install.sh -o /tmp/awg-relay-install.sh
sudo bash /tmp/awg-relay-install.sh
```

## Commands and updates

```bash
sudo awg-relay
sudo awg-relay add vpn1 --listen-port 443 --target-host vpn.example.com --target-port 52080 --public-host relay.example.com
sudo awg-relay status
sudo awg-relay doctor
sudo awg-relay update
sudo awg-relay export > relay-backup.json
sudo awg-relay import relay-backup.json
```

Replace example domains and ports with your own. Use a different inbound UDP port per destination. DNS targets refresh periodically, retaining the last working rules on DNS errors. This is ordinary UDP DNAT, not UDP-over-HTTPS or automatic server selection. It cannot fix an unreachable entry VPS or blocked UDP path.

Only project-managed firewall chains are changed. Independent native nftables forward hooks require separate coordination. Do not reload another firewall manager while applying rules. ip_forward is deliberately not disabled on removal, to avoid affecting other routing services.

The backup contains forwarding settings, not the backend's VPN database or keys. Keep a separate backup of the existing AWG service.

## Removal

```bash
sudo awg-relay uninstall
# Also remove saved relay configuration, if intended:
sudo awg-relay uninstall --purge
```

[Detailed Russian guide](README.md) · [Releases](https://github.com/dagmagnat/AWG-Relay/releases)
