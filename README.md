# SOC Log Analyzer

A Python-based security log analysis tool designed to detect suspicious authentication activity and generate structured security alerts.

This project was developed as a practical portfolio project to demonstrate foundational SOC Analyst skills, including log parsing, detection logic, event correlation, alert severity classification, automated testing, and incident investigation.

## Project Overview

SOC analysts monitor authentication events to identify suspicious activity that may indicate brute-force attacks, password spraying, or compromised accounts.

SOC Log Analyzer processes normalized authentication logs, applies detection rules, and generates alerts in the console, JSON, and TXT formats.

## Detection Capabilities

The analyzer currently supports five detection rules:

| Detection Rule | Description | Severity |
|---|---|---|
| Brute Force | Detects repeated failed login attempts against the same account from the same IP address. | MEDIUM |
| Success After Failures | Detects a successful login following multiple failed attempts from the same IP address and for the same user. | HIGH |
| Password Spraying | Detects failed login attempts against multiple accounts from the same IP address. | HIGH |
| Multiple IPs for One User | Detects successful logins for the same account from multiple IP addresses within a specified time window. | MEDIUM |
| RDP Brute Force | Detects repeated failed Remote Desktop login attempts using Windows Logon Type 10. | MEDIUM |

Severity levels are configurable in the application and represent the project's educational detection policy. An alert does not automatically confirm a successful compromise.

## Technical Features

- Authentication log parsing using Python regular expressions.
- IP address validation using Python's `ipaddress` module.
- Extraction of timestamps, usernames, event types, and IP addresses.
- Support for optional `logon_type` fields.
- UTF-8 BOM handling.
- Time-window-based event correlation.
- Detection thresholds configurable through command-line arguments.
- Alert severity classification.
- JSON and TXT report generation.
- Error handling for missing files and malformed log entries.
- Automated unit tests using `pytest`.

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
│   ├── multiple_ips_test.log
│   └── rdp_test.log
├── reports/
├── tests/
│   ├── test_log_parser.py
│   ├── test_detector.py
│   └── test_reporter.py
├── README.md
├── .gitignore
└── requirements.txt
```

## Requirements

- Python 3.10 or newer
- pip
- pytest

## Installation

Clone the repository:

```bash
git clone https://github.com/wasdnevermore/SOC-Log-Analyzer.git
cd SOC-Log-Analyzer
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the analyzer with the default log file:

```bash
python main.py
```

Specify a custom log file:

```bash
python main.py --log logs/auth.log
```

Configure the brute-force detection threshold and time window:

```bash
python main.py --threshold 5 --window 5
```

Configure the multiple-IP detection threshold:

```bash
python main.py --ip-threshold 3
```

Generate JSON and TXT reports:

```bash
python main.py --log logs/auth.log --json-report reports/report.json --txt-report reports/report.txt
```

Display available command-line options:

```bash
python main.py --help
```

## Log Format

The analyzer currently expects normalized authentication logs in the following format:

```text
2026-12-01 10:00:00 FAILED_LOGIN user=admin ip=192.168.1.50
2026-12-01 10:00:05 FAILED_LOGIN user=admin ip=192.168.1.50
2026-12-01 10:00:10 SUCCESS_LOGIN user=admin ip=192.168.1.50
```

For RDP-related events, an optional `logon_type` field can be included:

```text
2026-12-01 10:00:00 FAILED_LOGIN user=admin ip=192.168.1.50 logon_type=10
```

The analyzer uses Windows Logon Type 10 to identify Remote Desktop authentication events.

## Example Alert

```text
[ALERT] [MEDIUM] Possible RDP Brute Force

Source IP: 192.168.1.50
Username: admin
Attempts: 5
First seen: 2026-12-01 10:00:00
Last seen: 2026-12-01 10:00:20
```

## Testing

The project includes automated unit tests for:

- Log parsing and IP validation.
- Brute-force detection.
- Password spraying detection.
- Successful login after failed attempts.
- Multiple IP addresses associated with one user.
- RDP brute-force detection.
- JSON and TXT report generation.

Run all tests:

```bash
python -m pytest -v
```

**Current test status: 31 passed.**

## Limitations

This is an educational log analysis project and is not a production SIEM solution.

Current limitations:

- The analyzer processes normalized text logs rather than native Windows Event Log files.
- Native `.evtx` files and raw Windows Event XML are not currently supported.
- Windows events must be converted into the expected normalized log format before analysis.
- Detection rules use predefined thresholds and time windows.
- Alerts require manual investigation and contextual validation.
- The tool does not provide real-time log collection or centralized monitoring.

## Future Improvements

Planned improvements include:

- Native Windows Event Log collection and parsing.
- Integration with Wazuh or Splunk.
- MITRE ATT&CK technique mapping.
- Additional detection rules.
- Improved alert context and false-positive handling.
- More realistic Windows authentication log datasets.

## Skills Demonstrated

- Python programming
- Security log analysis
- Authentication event investigation
- Brute-force and password-spraying detection
- IP address analysis
- Time-based event correlation
- Detection engineering fundamentals
- JSON and TXT reporting
- Unit testing with pytest
- Git and GitHub

## Disclaimer

This project is intended for educational purposes and defensive security analysis only.

All included log files are synthetic test data. No real user credentials or private authentication data are included.

---

**Author:** [wasdnevermore](https://github.com/wasdnevermore)

**Repository:** [SOC Log Analyzer](https://github.com/wasdnevermore/SOC-Log-Analyzer)