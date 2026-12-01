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
        "SUCCESS_AFTER_FAILURES": "Successful login after multiple failed attempts."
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
                file.write(f"Type: {alert['type']}\n")
                file.write(
                    f"Description: {alert_descriptions.get(alert['type'], 'Unknown alert')}\n"
                )
                file.write(f"IP: {alert['ip']}\n")
                file.write(f"Attempts: {alert['attempts']}\n")
                file.write(f"First seen: {alert['first_seen']}\n")
                file.write(f"Last seen: {alert['last_seen']}\n")
                file.write("-" * 40 + "\n")

        print(f"\n[INFO] TXT report saved to {output_path}")

    except OSError as error:
        print(f"\n[ERROR] Failed to save TXT report: {error}")
