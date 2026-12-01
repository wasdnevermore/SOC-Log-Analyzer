# SOC Log Analyzer

A Python-based authentication log analysis tool designed to identify suspicious login activity and detect common authentication attacks.

This project was developed as a cybersecurity learning project focused on basic SOC L1 detection techniques.

## Features

- Parses authentication log files.
- Validates IP addresses using Python's `ipaddress` module.
- Identifies private and public IP addresses.
- Detects brute-force login attempts.
- Detects successful logins after multiple failed attempts.
- Detects password spraying activity.
- Detects successful logins from multiple IP addresses for the same user.
- Detects RDP brute-force attempts using Windows Logon Type 10.
- Supports optional `logon_type` fields in log entries.
- Handles UTF-8 BOM encoded log files.
- Uses configurable detection thresholds and time windows.
- Assigns severity levels to security alerts.
- Generates JSON and human-readable TXT reports.
- Handles invalid log entries and file errors.
- Includes automated tests with pytest.

## Detection Capabilities

### 1. Brute Force Detection

Identifies repeated failed login attempts targeting the same user account from the same IP address within a configurable time window.

RDP Logon Type 10 events are excluded from this rule and handled by a dedicated RDP detector.

### 2. Successful Login After Multiple Failures

Detects successful authentication events following multiple failed login attempts from the same IP address and for the same user within a configurable time window.

### 3. Password Spraying Detection

Identifies failed login attempts from the same IP address targeting multiple different user accounts within a configurable time window.

### 4. Multiple IPs for One User

Detects successful login events for the same user account originating from multiple IP addresses within a configurable time window.

### 5. RDP Brute Force Detection

Identifies repeated failed Remote Desktop login attempts targeting the same user account from the same IP address.

The detector filters events with `logon_type=10` and uses a configurable threshold and time window.

## Project Structure

```text
SOC-Log-Analyzer/
|-- main.py
|-- log_parser.py
|-- detector.py
|-- reporter.py
|-- logs/
|   |-- auth.log
|   |-- spraying_test.log
|   |-- multiple_ips_test.log
|   |-- rdp_test.log
|-- reports/
|-- tests/
|   |-- test_log_parser.py
|   |-- test_detector.py
|   |-- test_reporter.py
|-- README.md
|-- .gitignore
|-- requirements.txt
```

Generated reports are excluded from Git using `.gitignore`.

## Requirements

- Python 3.10 or higher
- pytest

## Installation

Clone the repository:

```bash
git clone https://github.com/wasdnevermore/SOC-Log-Analyzer.git
cd SOC-Log-Analyzer
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

Run the analyzer with default settings:

```bash
python main.py
```

Specify a custom log file:

```bash
python main.py --log logs/auth.log
```

Configure detection threshold and time window:

```bash
python main.py --threshold 3 --window 10
```

Configure the threshold for multiple IP detection:

```bash
python main.py --ip-threshold 4
```

Specify custom report paths:

```bash
python main.py --json-report reports/test.json --txt-report reports/test.txt
```

View all available command-line options:

```bash
python main.py --help
```

## Log Format

The analyzer currently processes normalized text-based authentication logs.

Example:

```text
2026-12-01 10:00:00 FAILED_LOGIN user=admin ip=192.168.1.50 logon_type=10
```

The `logon_type` field is optional. Log entries without this field remain supported.

**Important:** The project does not currently parse native Windows Event Log `.evtx` files or raw Windows Event XML. Windows events must first be converted into the supported normalized text format.

## Reports

The analyzer generates two types of reports:

- **JSON report** — structured analysis summary and security alerts, suitable for further processing.
- **TXT report** — human-readable summary containing detected alerts, descriptions, and severity levels.

## Severity Levels

The analyzer assigns basic severity levels to detected alerts:

| Alert Type | Severity |
|---|---|
| Brute Force | MEDIUM |
| Successful Login After Failures | HIGH |
| Password Spraying | HIGH |
| Multiple IPs for One User | MEDIUM |
| RDP Brute Force | MEDIUM |

These severity levels are simplified educational classifications. In a real SOC environment, severity should also depend on account privileges, asset criticality, and incident context.

## Running Tests

Run the automated test suite:

```bash
python -m pytest -v
```

The current test suite contains 31 automated tests covering log parsing, detection rules, and report generation.

## Technologies

- Python
- Regular expressions
- `ipaddress`
- `argparse`
- `collections.defaultdict`
- pytest
- JSON

## Project Status

The project currently includes five authentication detection rules, log parsing, IP validation, severity classification, JSON and TXT report generation, and automated tests.

This is an educational portfolio project and is not intended to replace a production SIEM solution.

## Disclaimer

This tool is intended for educational purposes and authorized security monitoring only.