# 🛡️ Threat Intelligence IOC Checker

> A Python-based cybersecurity tool that validates and classifies Indicators of Compromise (IOCs) including IP addresses, domain names, and file hashes.

---

## Overview

Threat Intelligence IOC Checker is a command-line application written in Python that demonstrates core Security Operations Center (SOC) and incident response concepts.

The tool accepts an Indicator of Compromise (IOC), determines its type, searches a local threat intelligence database, and provides a security classification along with recommended response actions.

This project was created to demonstrate practical Python programming, cybersecurity fundamentals, defensive coding practices, and structured incident triage.

---

## Features

- Validate IPv4 and IPv6 addresses
- Validate domain names
- Detect MD5 hashes
- Detect SHA-1 hashes
- Detect SHA-256 hashes
- Search a local threat intelligence database
- Classify indicators by severity
- Generate incident-style reports
- Handle invalid input safely
- Clean command-line interface

---

## Technologies Used

- Python 3
- JSON
- Regular Expressions
- `ipaddress`
- `hashlib`
- `datetime`
- `pathlib`

---

## Project Structure

```
threat-intelligence-ioc-checker/
│
├── ioc_checker.py
├── indicators.json
├── README.md
└── .gitignore
```

---

## How It Works

1. User enters an IOC.
2. The application identifies whether it is:
   - IP Address
   - Domain
   - MD5 Hash
   - SHA-1 Hash
   - SHA-256 Hash
3. The IOC is searched against the local threat database.
4. The application returns:
   - Classification
   - Threat Type
   - Severity
   - Recommended Response

---

## Example

### Input

```
185.220.101.1
```

### Output

```
Classification:
Malicious

Threat:
Tor Exit Node

Severity:
High

Recommendation:
Block the IP and investigate related network activity.
```

---

## Skills Demonstrated

This project demonstrates:

- Python Programming
- Cybersecurity Fundamentals
- Threat Intelligence
- IOC Identification
- Incident Response
- Input Validation
- JSON Parsing
- File Handling
- Error Handling
- Secure Coding Practices

---

## Future Enhancements

- VirusTotal API integration
- AbuseIPDB integration
- AlienVault OTX integration
- URL reputation analysis
- Batch IOC scanning
- CSV import/export
- HTML report generation
- PDF report generation
- GUI application
- REST API version
- Docker deployment
- Automated unit tests

---

## Why I Built This

I wanted to create a practical project that mirrors tasks performed by Security Operations Center (SOC) analysts during incident triage. The goal was to strengthen my Python skills while demonstrating an understanding of threat intelligence workflows and defensive security practices.

---

## License

This project is licensed under the MIT License.

---

## Author

**Micah [darksynario] Brown**

Python Developer • Threat Intelligence Enthusiast