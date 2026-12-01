
import argparse

from log_parser import load_logs
from detector import detect_brute_force, detect_success_after_failures
from reporter import save_report, save_txt_report


def main():
    parser = argparse.ArgumentParser(
        description="SOC Log Analyzer - Authentication Log Analysis Tool"
    )

    parser.add_argument(
        "--log",
        default="logs/auth.log",
        help="Path to authentication log file"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        choices=range(1, 101),
        help="Number of failed login attempts to detect brute force (1-100)"
    )

    parser.add_argument(
        "--window",
        type=int,
        default=5,
        choices=range(1, 61),
        help="Time window in minutes for brute force detection (1-60)"
    )

    parser.add_argument(
        "--json-report",
        default="reports/report.json",
        help="Path to save JSON report"
    )

    parser.add_argument(
        "--txt-report",
        default="reports/report.txt",
        help="Path to save TXT report"
    )

    args = parser.parse_args()

    events = load_logs(args.log)

    if not events:
        print("[ERROR] No log events loaded. Analysis stopped.")
        return

    successful = sum(
        event["event"] == "SUCCESS_LOGIN"
        for event in events
    )

    failed = sum(
        event["event"] == "FAILED_LOGIN"
        for event in events
    )

    print("\n========== SOC LOG ANALYZER ==========")
    print(f"Total events: {len(events)}")
    print(f"Successful logins: {successful}")
    print(f"Failed logins: {failed}")

    alerts = detect_brute_force(
        events,
        threshold=args.threshold,
        window_minutes=args.window
    )

    success_alerts = detect_success_after_failures(
        events,
        threshold=args.threshold,
        window_minutes=args.window
    )

    alerts.extend(success_alerts)

    print("\n========== SECURITY ALERTS ==========")

    if not alerts:
        print("No suspicious activity detected.")

    private_ips = sum(
        event["is_private"]
        for event in events
    )

    print(f"Private IP events: {private_ips}")

    for alert in alerts:
        if alert["type"] == "BRUTE_FORCE":
            description = "Possible Brute Force"

        elif alert["type"] == "SUCCESS_AFTER_FAILURES":
            description = "Successful Login After Multiple Failures"

        else:
            description = "Unknown Security Event"

        print(f"\n[ALERT] {description}")
        print(f"Source IP: {alert['ip']}")
        print(f"Attempts: {alert['attempts']}")
        print(f"First seen: {alert['first_seen']}")
        print(f"Last seen: {alert['last_seen']}")

    save_report(events, alerts, args.json_report)
    save_txt_report(events, alerts, args.txt_report)


if __name__ == "__main__":
    main()
