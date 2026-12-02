# CMAGINET Defense 2.0

## Abstract

CMAGINET Defense is a lightweight security tool designed to detect and mitigate HTTP flood attacks, vulnerability scanning, and abusive web traffic on cPanel/WHM servers. It integrates with CSF Firewall, IPSet, and local MaxMind GeoLite2 databases to provide near-real-time threat detection and automated IP blocking while minimizing CPU, RAM, and disk usage.

## Key Features

- Continuous HTTP/HTTPS traffic monitoring.
- Incremental Apache log processing.
- HTTP flood and vulnerability scanning detection.
- Automated temporary IP blocking through CSF.
- Local GeoIP lookup using existing MaxMind databases.
- Geographic-based configurable security thresholds.
- Verified search engine crawler protection.
- Custom IP and CIDR allowlists.
- Minimal CPU and memory footprint by design.
- No external GeoIP API requests.
- No additional Python dependencies.
- Persistent systemd service.
- Dry-run and automatic enforcement modes.

## Requirements

- Linux with systemd.
- Python 3.8 or later.
- cPanel/WHM and Apache.
- CSF Firewall with IPSet recommended.
- MaxMind GeoLite2 Country database.
- Root privileges.

## Security Policy

| Detection rule | International | Ecuador |
|---|---:|---:|
| Requests per 10 seconds | 150 | 300 |
| Requests per 60 seconds | 300 | 600 |
| Requests per 300 seconds | 600 | 1200 |
| HTTP 404 errors per minute | 20 | 60 |
| Temporary block duration | 24 hours | 24 hours |

All thresholds are configurable.

## Development Status

Version 2.0 supports IPv4 traffic and is designed for resource-constrained production servers. Performance and security thresholds should be validated in dry-run mode before enabling automatic enforcement.

## Developer

**CMAGINET-EC Cía. Ltda.**

https://www.cmaginet.com

Ecuador — 2026

*Lightweight security. Automated threat detection. Efficient web infrastructure protection.*