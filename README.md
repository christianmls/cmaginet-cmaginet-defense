# CMAGINET Defense 2.1

**Lightweight HTTP Flood Protection for cPanel/WHM Servers**

Developed by **CMAGINET-EC Cía. Ltda.**

## Abstract

CMAGINET Defense is a lightweight security solution designed to detect and mitigate HTTP flood attacks, vulnerability scanning, and abusive web traffic. It integrates with CSF Firewall and local MaxMind GeoLite2 databases to provide continuous threat detection and automated IP blocking with minimal CPU, RAM, and disk usage, while protecting verified search engine crawlers.

## Features

- Continuous HTTP/HTTPS traffic monitoring.
- Recursive and incremental Apache log processing.
- HTTP flood detection, including HTTP 200 responses.
- Vulnerability scanning detection.
- Automated temporary IP blocking through CSF Firewall.
- Local GeoIP lookup using existing MaxMind databases.
- Configurable geographic-based security thresholds.
- Verified search engine crawler protection.
- Improved reverse DNS verification with NXDOMAIN support.
- Automatic crawler IP range updates every six hours.
- Custom IP and CIDR allowlists.
- Health monitoring and traffic statistics every 60 seconds.
- Top 10 active IP addresses.
- Low CPU and memory consumption by design.
- Persistent systemd service.
- Automatic installation and migration.
- Dry-run and automatic enforcement modes.
- No additional Python packages required.

## Requirements

- Linux with systemd.
- Python 3.8 or later.
- cPanel/WHM and Apache.
- CSF Firewall.
- MaxMind GeoLite2 configured in CSF.
- IPSet enabled (recommended).
- Git and dig utilities.
- Root privileges.
- Internet connectivity for verified crawler network updates.

### Recommended CSF Configuration

```ini
LF_IPSET = "1"
CC_SRC = "1"
CC_LOOKUPS = "1"
TESTING = "0"
```

The following MaxMind databases must be available:

```text
/var/lib/csf/Geo/GeoLite2-Country-Blocks-IPv4.csv
/var/lib/csf/Geo/GeoLite2-Country-Locations-en.csv
```

## Installation

Run the following commands as root:

```bash
cd /usr/local/src

git clone https://github.com/christianmls/cmaginet-cmaginet-defense.git

cd cmaginet-cmaginet-defense

bash install.sh
```

New installations start in dry-run mode by default.

### Installation with Automatic Enforcement

To install and enable automatic IP blocking:

```bash
cd /usr/local/src

git clone https://github.com/christianmls/cmaginet-cmaginet-defense.git

cd cmaginet-cmaginet-defense

bash install.sh --apply
```

Automatic enforcement should only be enabled after reviewing detection thresholds, trusted proxies, and allowlists.

### Installation in Dry-Run Mode

```bash
bash install.sh --dry-run
```

This mode detects suspicious traffic without modifying firewall rules.

### Automatic Installer

The installer automatically performs the following tasks:

- Validates system requirements.
- Verifies local MaxMind databases.
- Validates Python syntax.
- Creates required directories.
- Backs up existing installations.
- Preserves local configuration and allowlists.
- Migrates previous CMAGINET Defense installations.
- Disables the legacy monitoring cron.
- Updates verified crawler IP networks.
- Configures automatic SEO database updates.
- Installs the systemd service.
- Enables automatic startup.
- Starts and verifies the service.

## Update

To update an existing installation:

```bash
cd /usr/local/src/cmaginet-cmaginet-defense

git pull --ff-only && bash install.sh
```

Existing configuration and enforcement mode are preserved.

To explicitly enable automatic enforcement during an update:

```bash
git pull --ff-only && bash install.sh --apply
```

Local modifications to the installed Python script may be overwritten during updates.

## Configuration

The main configuration file is located at:

```text
/etc/cmaginet_defense/config-v2.json
```

Edit the configuration:

```bash
nano /etc/cmaginet_defense/config-v2.json
```

### Recommended Aggressive Protection Profile

| Detection rule | International | Ecuador |
|---|---:|---:|
| Requests per 10 seconds | 40 | 150 |
| Requests per 60 seconds | 80 | 350 |
| Requests per 300 seconds | 200 | 900 |
| HTTP 404 errors per 60 seconds | 10 | 30 |
| Temporary block duration | 24 hours | 24 hours |

Configuration example:

```json
"thresholds": {
    "foreign": [40, 80, 200, 10],
    "EC": [150, 350, 900, 30]
}
```

These thresholds are an aggressive protection profile and should be adjusted according to legitimate server traffic. Repository defaults may differ.

Apply configuration changes:

```bash
systemctl restart cmaginet-defense
```

## Allowlist

Trusted IP addresses and CIDR networks can be added to:

```text
/etc/cmaginet_defense/allowlist.txt
```

CMAGINET Defense also checks the existing CSF allowlist:

```text
/etc/csf/csf.allow
```

## SEO Protection

CMAGINET Defense protects verified crawler networks, including:

- Googlebot.
- Bingbot.
- Applebot.
- OAI-SearchBot.
- GPTBot.
- ChatGPT-User.
- Google Special Crawlers.
- Google User-Triggered Fetchers.
- OpenAI AdsBot.

Crawler identification uses official IP ranges and reverse DNS verification.

NXDOMAIN and valid DNS responses without PTR records no longer prevent an IP from being evaluated for blocking.

Actual DNS failures remain subject to conservative verification.

Crawler networks are refreshed automatically every six hours.

To refresh them manually:

```bash
/usr/bin/python3 \
/opt/cmaginet_defense/cmaginet_defense_v2.py \
--refresh-seo
```

## Monitoring

### Real-Time Activity

```bash
journalctl -u cmaginet-defense -f -o cat
```

### Service Status

```bash
systemctl status cmaginet-defense --no-pager
```

### Recent Events

```bash
journalctl -u cmaginet-defense -n 50 --no-pager
```

### Health Statistics

```bash
journalctl -u cmaginet-defense -f -o cat | grep HEALTH
```

Health monitoring includes:

- Monitored log files.
- Processed HTTP requests.
- Active IP addresses.
- Pending blocking requests.
- IP addresses under cooldown.
- Top 10 active IP addresses.

### Event Types

| Event | Description |
|---|---|
| START | Service successfully started. |
| HEALTH | Periodic activity statistics. |
| PROTECTED | Trusted IP or verified crawler. |
| WOULD_BLOCK | Blocking candidate detected in dry-run mode. |
| BLOCK_REQUESTED | Blocking command accepted by CSF. |
| ERROR_NO_CONFIRMED_BLOCK | Blocking or verification error. |

## Firewall Management

### List Active Temporary Blocks

```bash
csf -t | grep CMAGINET
```

### Count Active CMAGINET Blocks

```bash
csf -t | grep -c CMAGINET
```

### Inspect an IP Address

```bash
csf -g IP_ADDRESS
```

### Remove a Temporary Block

```bash
csf -tr IP_ADDRESS
```

Blocks are applied to inbound TCP ports 80 and 443.

## Resource Monitoring

```bash
PID=$(systemctl show -p MainPID --value cmaginet-defense)

ps -p "$PID" -o pid,etime,%cpu,%mem,rss
```

CMAGINET Defense is designed to minimize resource consumption through incremental log processing, compact traffic counters, local GeoIP lookups, and asynchronous evaluation of blocking candidates.

Actual resource consumption depends on traffic volume and server configuration.

## Service Management

```bash
# Start
systemctl start cmaginet-defense

# Stop
systemctl stop cmaginet-defense

# Restart
systemctl restart cmaginet-defense

# Enable automatic startup
systemctl enable cmaginet-defense

# Disable automatic startup
systemctl disable cmaginet-defense
```

## Installation Paths

```text
/opt/cmaginet_defense/
/etc/cmaginet_defense/
/var/lib/cmaginet_defense/
/var/log/cmaginet_defense/
/etc/systemd/system/cmaginet-defense.service
/etc/cron.d/cmaginet_defense_seo
```

## Limitations

- IPv4 traffic monitoring.
- Log-based detection occurs after requests reach the web server.
- Cloudflare and other reverse proxies may require additional WAF protection.
- Blocking thresholds must be adjusted to avoid false positives.
- Distributed attacks may require additional mitigation mechanisms.
- Actual DNS failures may temporarily prevent automatic blocking.
- CMAGINET Defense complements existing security systems and does not replace upstream DDoS protection.

## Changelog

### Version 2.1

- Fixed recursive Apache log monitoring.
- Improved log file discovery.
- Added inode-based log deduplication.
- Excluded bandwidth accounting logs.
- Added monitoring of static resource requests.
- Added periodic health statistics.
- Added top 10 active IP addresses.
- Fixed reverse DNS verification for NXDOMAIN responses.
- Validated automatic CSF blocking in a production environment.

### Version 2.0

- Introduced automatic installation.
- Migrated from cron to systemd.
- Implemented incremental log processing.
- Integrated local MaxMind GeoLite2 databases.
- Removed external GeoIP API dependencies.
- Added configurable detection windows.
- Added geographic-based thresholds.
- Introduced continuous traffic monitoring.

## Developer

**CMAGINET-EC Cía. Ltda.**

Website: https://www.cmaginet.com

GitHub: https://github.com/christianmls/cmaginet-cmaginet-defense

Ecuador — 2026

---

*Lightweight security. Automated threat detection. Efficient web infrastructure protection.*