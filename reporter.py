
import json
from datetime import datetime
from pathlib import Path


def prepare_output_directory(output_path):
    directory = Path(output_path).parent
    directory.mkdir(parents=True, exist_ok=True)


def save_report(events, alerts, output_path="reports/report.json"):
    report = {
        "generated_at": datetime.now().isoformat(),
        "summary": {
            "total_events": len(events),
            "successful_logins": sum(
                event["event"] == "SUCCESS_LOGIN"
                for event in events
            ),
            "failed_logins": sum(
                event["event"] == "FAILED_LOGIN"
                for event in events
            ),
            "total_alerts": len(alerts)
        },
        "alerts": alerts
    }

    try:
        prepare_output_directory(output_path)

        with open(output_path, "w", encoding="utf-8") as file:
            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False,
                default=str
            )

        print(f"\n[INFO] Report saved to {output_path}")

    except OSError as error:
        print(f"\n[ERROR] Failed to save JSON report: {error}")


def save_txt_report(events, alerts, output_path="reports/report.txt"):

    alert_descriptions = {
        "BRUTE_FORCE": "Multiple failed login attempts detected.",
        "SUCCESS_AFTER_FAILURES": "Successful login after multiple failed attempts.",
        "PASSWORD_SPRAYING": "Possible password spraying attack detected.",
        "MULTIPLE_IPS_FOR_USER": "User login detected from multiple IP addresses.",
        "RDP_BRUTE_FORCE": "Multiple failed Remote Desktop login attempts detected."
    }

    successful = sum(
        event["event"] == "SUCCESS_LOGIN"
        for event in events
    )

    failed = sum(
        event["event"] == "FAILED_LOGIN"
        for event in events
    )

    try:
        prepare_output_directory(output_path)

        with open(output_path, "w", encoding="utf-8") as file:
            file.write("SOC LOG ANALYZER REPORT\n")
            file.write("=" * 40 + "\n\n")

            file.write(f"Generated at: {datetime.now()}\n\n")

            file.write("SUMMARY\n")
            file.write("-" * 40 + "\n")
            file.write(f"Total events: {len(events)}\n")
            file.write(f"Successful logins: {successful}\n")
            file.write(f"Failed logins: {failed}\n")
            file.write(f"Total alerts: {len(alerts)}\n\n")

            file.write("ALERTS\n")
            file.write("-" * 40 + "\n")

            if not alerts:
                file.write("No alerts detected.\n")

            for alert in alerts:
                alert_type = alert.get("type", "UNKNOWN")
                severity = alert.get("severity", "LOW")

                file.write(f"Type: {alert_type}\n")
                file.write(f"Severity: {severity}\n")

                file.write(
                    f"Description: {alert_descriptions.get(alert_type, 'Unknown alert')}\n"
                )

                if "ip" in alert:
                    file.write(f"IP: {alert['ip']}\n")

                if "user" in alert:
                    file.write(f"Username: {alert['user']}\n")

                if "ips" in alert:
                    file.write(
                        f"Source IPs: {', '.join(map(str, alert['ips']))}\n"
                    )

                if "users" in alert:
                    file.write(
                        f"Targeted accounts: {', '.join(map(str, alert['users']))}\n"
                    )

                if "unique_users" in alert:
                    file.write(f"Unique users: {alert['unique_users']}\n")

                if "unique_ips" in alert:
                    file.write(f"Unique IPs: {alert['unique_ips']}\n")

                if "attempts" in alert:
                    file.write(f"Attempts: {alert['attempts']}\n")

                if "first_seen" in alert:
                    file.write(f"First seen: {alert['first_seen']}\n")

                if "last_seen" in alert:
                    file.write(f"Last seen: {alert['last_seen']}\n")

                file.write("-" * 40 + "\n")

        print(f"\n[INFO] TXT report saved to {output_path}")

    except OSError as error:
        print(f"\n[ERROR] Failed to save TXT report: {error}")
