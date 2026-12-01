import re
from datetime import datetime
import ipaddress

LOG_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<event>FAILED_LOGIN|SUCCESS_LOGIN) "
    r"user=(?P<user>\S+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_log_line(line: str):
    match = LOG_PATTERN.match(line.strip())

    if not match:
        return None

    data = match.groupdict()
    try:
        ip_obj = ipaddress.ip_address(data["ip"])
    except ValueError:
        return None

    data["ip_version"] = ip_obj.version
    data["is_private"] = ip_obj.is_private
    data["timestamp"] = datetime.strptime(
        data["timestamp"], "%Y-%m-%d %H:%M:%S"
    )

    return data


def load_logs(file_path):
    events = []

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                event = parse_log_line(line)

                if event:
                    events.append(event)
                else:
                    print(
                        f"[WARNING] Invalid log at line {line_number}"
                    )

    except FileNotFoundError:
        print(f"[ERROR] Log file not found: {file_path}")
        return []

    return events