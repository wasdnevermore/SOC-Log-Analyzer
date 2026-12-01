
import argparse

from log_parser import load_logs
from detector import (
    detect_brute_force,
    detect_success_after_failures,
    detect_password_spraying,
    detect_multiple_ips_for_user,
    detect_rdp_brute_force
)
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
        help="Detection threshold for failed login attempts and Password Spraying"
    )

    parser.add_argument(
        "--window",
        type=int,
        default=5,
        choices=range(1, 61),
        help="Time window in minutes"
    )

    parser.add_argument(
        "--ip-threshold",
        type=int,
        default=3,
        choices=range(2, 101),
        help="Minimum number of unique IPs for one user"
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

    spraying_alerts = detect_password_spraying(
        events,
        threshold=args.threshold,
        window_minutes=args.window
    )

    multiple_ip_alerts = detect_multiple_ips_for_user(
        events,
        threshold=args.ip_threshold,
        window_minutes=args.window
    )

    rdp_alerts = detect_rdp_brute_force(
        events,
        threshold=args.threshold,
        window_minutes=args.window
    )

    alerts.extend(success_alerts)
    alerts.extend(spraying_alerts)
    alerts.extend(multiple_ip_alerts)
    alerts.extend(rdp_alerts)

    print("\n========== SECURITY ALERTS ==========")

    alert_descriptions = {
        "BRUTE_FORCE": "Possible Brute Force",
        "SUCCESS_AFTER_FAILURES": "Successful Login After Multiple Failures",
        "PASSWORD_SPRAYING": "Possible Password Spraying",
        "MULTIPLE_IPS_FOR_USER": "User Login From Multiple IPs",
        "RDP_BRUTE_FORCE": "Possible RDP Brute Force"
    }

    severity_levels = {
        "BRUTE_FORCE": "MEDIUM",
        "RDP_BRUTE_FORCE": "MEDIUM",
        "SUCCESS_AFTER_FAILURES": "HIGH",
        "PASSWORD_SPRAYING": "HIGH",
        "MULTIPLE_IPS_FOR_USER": "MEDIUM"
    }

    if not alerts:
        print("No suspicious activity detected.")

    private_ips = sum(
        event["is_private"]
        for event in events
    )

    print(f"Private IP events: {private_ips}")

    for alert in alerts:
        alert_type = alert.get("type", "UNKNOWN")

        description = alert_descriptions.get(
            alert_type,
            "Unknown Security Event"
        )

        severity = severity_levels.get(
            alert_type,
            "LOW"
        )

        alert["severity"] = severity

        print(f"\n[ALERT] [{severity}] {description}")

        if "ip" in alert:
            print(f"Source IP: {alert['ip']}")

        if "user" in alert:
            print(f"Username: {alert['user']}")

        if "attempts" in alert:
            print(f"Attempts: {alert['attempts']}")

        if "first_seen" in alert:
            print(f"First seen: {alert['first_seen']}")

        if "last_seen" in alert:
            print(f"Last seen: {alert['last_seen']}")

        if alert_type == "PASSWORD_SPRAYING":
            print(f"Unique users targeted: {alert['unique_users']}")
            print(f"Targeted accounts: {', '.join(alert['users'])}")

        elif alert_type == "MULTIPLE_IPS_FOR_USER":
            print(f"Unique source IPs: {alert['unique_ips']}")
            print(f"Source IP addresses: {', '.join(alert['ips'])}")

    save_report(events, alerts, args.json_report)
    save_txt_report(events, alerts, args.txt_report)


if __name__ == "__main__":
    main()
