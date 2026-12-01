from collections import defaultdict


def detect_brute_force(events, threshold=5, window_minutes=5):
    failed_attempts = defaultdict(list)

    for event in events:
        if event["event"] == "FAILED_LOGIN":
            failed_attempts[event["ip"]].append(
                event["timestamp"]
            )

    alerts = []

    for ip, timestamps in failed_attempts.items():
        timestamps.sort()

        left = 0

        for right in range(len(timestamps)):
            while (
                timestamps[right] - timestamps[left]
            ).total_seconds() > window_minutes * 60:
                left += 1

            attempts = right - left + 1

            if attempts >= threshold:
                alerts.append({
                    "ip": ip,
                    "attempts": attempts,
                    "first_seen": timestamps[left],
                    "last_seen": timestamps[right],
                    "type": "BRUTE_FORCE"
                })
                break

    return alerts


def detect_success_after_failures(events, threshold=3, window_minutes=5):
    alerts = []

    for success in events:
        if success["event"] != "SUCCESS_LOGIN":
            continue

        ip = success["ip"]
        success_time = success["timestamp"]

        previous_failures = [
            event["timestamp"]
            for event in events
            if (
                event["event"] == "FAILED_LOGIN"
                and event["ip"] == ip
                and 0 <= (success_time - event["timestamp"]).total_seconds()
                <= window_minutes * 60
            )
        ]

        if len(previous_failures) >= threshold:
            alerts.append({
                "ip": ip,
                "attempts": len(previous_failures),
                "first_seen": min(previous_failures),
                "last_seen": max(previous_failures),
                "type": "SUCCESS_AFTER_FAILURES"
            })

    return alerts

