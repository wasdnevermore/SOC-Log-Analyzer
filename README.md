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
- Uses configurable detection thresholds and time windows.
- Assigns severity levels to security alerts.
- Generates JSON and human-readable TXT reports.
- Handles invalid log entries and file errors.
- Includes automated tests with pytest.

## Detection Capabilities

### 1. Brute Force Detection

Identifies repeated failed login attempts targeting the same user account from the same IP address within a configurable time window.

### 2. Successful Login After Multiple Failures

Detects successful authentication events following multiple failed login attempts from the same IP address.

### 3. Password Spraying Detection

Identifies failed login attempts from the same IP address targeting multiple different user accounts within a configurable time window.

### 4. Multiple IPs for One User

Detects successful login events for the same user account originating from multiple IP addresses within a configurable time window.

## Project Structure

```text
SOC-Log-Analyzer/
├── main.py
├── log_parser.py
├── detector.py
├── reporter.py
├── logs/
│   ├── auth.log
│   ├── spraying_test.log
│   └── multiple_ips_test.log
├── reports/
│   ├── report.json
│   └── report.txt
├── tests/
│   ├── test_log_parser.py
│   ├── test_detector.py
│   └── test_reporter.py
├── README.md
├── .gitignore
└── requirements.txt
```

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

These severity levels are simplified educational classifications. In a real SOC environment, severity should also depend on account privileges, asset criticality, and incident context.

## Running Tests

Run the automated test suite:

```bash
python -m pytest -v
```

## Technologies

- Python
- Regular expressions
- `ipaddress`
- `argparse`
- `collections.defaultdict`
- pytest
- JSON

## Project Status

The project currently includes four authentication detection rules, log parsing, IP validation, severity classification, report generation, and automated tests.

This is an educational portfolio project and is not intended to replace a production SIEM solution.

## Disclaimer

This tool is intended for educational purposes and authorized security monitoring only.