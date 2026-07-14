import hashlib
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path


DATABASE_FILE = Path(__file__).with_name("indicators.json")


def load_database() -> dict:
    """Load the local threat-intelligence database."""
    try:
        with DATABASE_FILE.open("r", encoding="utf-8") as file:
            return json.load(file)
    except FileNotFoundError:
        raise SystemExit("Error: indicators.json was not found.")
    except json.JSONDecodeError:
        raise SystemExit("Error: indicators.json contains invalid JSON.")


def is_valid_ip(value: str) -> bool:
    """Return True if the value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_valid_domain(value: str) -> bool:
    """Perform basic domain validation."""
    pattern = re.compile(
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )
    return bool(pattern.fullmatch(value))


def identify_hash_type(value: str):
    """Identify common hash types."""
    if not re.fullmatch(r"[a-fA-F0-9]+", value):
        return None

    if len(value) == 32:
        return "MD5"
    elif len(value) == 40:
        return "SHA-1"
    elif len(value) == 64:
        return "SHA-256"

    return None


def identify_ioc_type(value: str):
    """Determine whether the IOC is an IP, domain, or hash."""
    if is_valid_ip(value):
        return "ips", "IP Address"

    hash_type = identify_hash_type(value)
    if hash_type:
        return "hashes", f"{hash_type} Hash"

    if is_valid_domain(value):
        return "domains", "Domain"

    return None, None


def calculate_report_id(indicator: str):
    timestamp = datetime.now().isoformat()
    data = f"{indicator}{timestamp}".encode()
    return hashlib.sha256(data).hexdigest()[:12].upper()


def lookup_indicator(database, category, indicator):
    indicator = indicator.lower()

    if indicator in database.get(category, {}):
        return database[category][indicator]

    return {
        "classification": "Unknown",
        "threat": "No Local Match",
        "severity": "Unknown",
        "recommendation": "Search additional threat-intelligence sources and continue monitoring."
    }


def print_report(indicator, indicator_type, result):
    print("\n" + "=" * 60)
    print("THREAT INTELLIGENCE IOC REPORT")
    print("=" * 60)
    print(f"Report ID:       {calculate_report_id(indicator)}")
    print(f"Generated:       {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Indicator:       {indicator}")
    print(f"Type:            {indicator_type}")
    print(f"Classification:  {result['classification']}")
    print(f"Threat:          {result['threat']}")
    print(f"Severity:        {result['severity']}")
    print(f"Recommendation:  {result['recommendation']}")
    print("=" * 60)


def main():
    database = load_database()

    print("Threat Intelligence IOC Checker")
    print("--------------------------------")
    print("Supports:")
    print("- IPv4 / IPv6")
    print("- Domains")
    print("- MD5")
    print("- SHA-1")
    print("- SHA-256")
    print("\nType 'quit' to exit.\n")

    while True:
        indicator = input("Enter IOC: ").strip()

        if indicator.lower() in ["quit", "exit", "q"]:
            print("Goodbye.")
            break

        category, indicator_type = identify_ioc_type(indicator)

        if category is None:
            print("Invalid IOC. Please enter a valid IP, domain, or hash.")
            continue

        result = lookup_indicator(database, category, indicator)

        print_report(indicator, indicator_type, result)


if __name__ == "__main__":
    main()