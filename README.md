
# SOC Log Analyzer

A Python-based authentication log analysis tool designed to detect suspicious login activity and potential brute-force attacks.

## Features

- Parses authentication logs.
- Validates IP addresses.
- Identifies private and public IP addresses.
- Detects brute-force login attempts.
- Detects successful logins after multiple failed attempts.
- Supports configurable detection thresholds and time windows.
- Generates JSON and TXT reports.
- Handles invalid log entries and file errors.
- Includes automated tests with pytest.

## Project Structure

```text
SOC-Log-Analyzer/
├── main.py
├── log_parser.py
├── detector.py
├── reporter.py
├── logs/
│   └── auth.log
├── reports/
├── tests/
│   ├── test_log_parser.py
│   ├── test_detector.py
│   └── test_reporter.py
└── README.md
```

## Requirements

- Python 3.10 or higher
- pytest (for running tests)

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/SOC-Log-Analyzer.git
cd SOC-Log-Analyzer
```

Install pytest:

```bash
python -m pip install pytest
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

Specify custom report paths:

```bash
python main.py --json-report reports/test.json --txt-report reports/test.txt
```

View available command-line options:

```bash
python main.py --help
```

## Detection Logic

### Brute Force Detection

Identifies multiple failed login attempts from the same IP address within a configurable time window.

### Successful Login After Multiple Failures

Detects successful authentication events that occur after repeated failed login attempts from the same IP address.

## Reports

The analyzer generates two types of reports:

- **JSON report** — structured output containing analysis summary and security alerts.
- **TXT report** — human-readable summary of detected events.

## Running Tests

Run the automated test suite:

```bash
python -m pytest -v
```

## Project Status

This project was developed as a cybersecurity learning and portfolio project focused on authentication log analysis and basic SOC L1 detection techniques.

## Disclaimer

This tool is intended for educational and authorized security monitoring purposes only.
