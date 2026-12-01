from collections import defaultdict



def detect_brute_force(events, threshold=5, window_minutes=5):
    failed_attempts = defaultdict(list)

    for event in events:
        if (
        event["event"] == "FAILED_LOGIN"
        and event.get("logon_type") != 10
    ):
            key = (event["ip"], event["user"])

            failed_attempts[key].append(
                event["timestamp"]
            )

    alerts = []

    for (ip, user), timestamps in failed_attempts.items():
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
                    "user": user,
                    "attempts": attempts,
                    "first_seen": timestamps[left],
                    "last_seen": timestamps[right],
                    "type": "BRUTE_FORCE"
                })
                break

    return alerts


def detect_rdp_brute_force(events, threshold=5, window_minutes=5):
    failed_attempts = defaultdict(list)

    for event in events:
        if (
            event["event"] == "FAILED_LOGIN"
            and event.get("logon_type") == 10
        ):
            key = (event["ip"], event["user"])

            failed_attempts[key].append(
                event["timestamp"]
            )

    alerts = []

    for (ip, user), timestamps in failed_attempts.items():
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
                    "user": user,
                    "attempts": attempts,
                    "first_seen": timestamps[left],
                    "last_seen": timestamps[right],
                    "type": "RDP_BRUTE_FORCE"
                })
                break

    return alerts


def detect_success_after_failures(events, threshold=3, window_minutes=5):
    alerts = []

    for success in events:
        if success["event"] != "SUCCESS_LOGIN":
            continue

        ip = success["ip"]
        user = success["user"]
        success_time = success["timestamp"]

        previous_failures = [
            event["timestamp"]
            for event in events
            if (
                event["event"] == "FAILED_LOGIN"
                and event["ip"] == ip
                and event["user"] == user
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



def detect_password_spraying(events, threshold=5, window_minutes=5):
    failed_attempts = defaultdict(list)

    for event in events:
        if event["event"] == "FAILED_LOGIN":
            failed_attempts[event["ip"]].append(
                (event["timestamp"], event["user"])
            )

    alerts = []

    for ip, attempts in failed_attempts.items():
        attempts.sort(key=lambda item: item[0])

        left = 0

        for right in range(len(attempts)):
            while (
                attempts[right][0] - attempts[left][0]
            ).total_seconds() > window_minutes * 60:
                left += 1

            window_attempts = attempts[left:right + 1]

            unique_users = {
                user for timestamp, user in window_attempts
            }

            if len(unique_users) >= threshold:
                alerts.append({
                    "ip": ip,
                    "attempts": len(window_attempts),
                    "unique_users": len(unique_users),
                    "users": sorted(unique_users),
                    "first_seen": attempts[left][0],
                    "last_seen": attempts[right][0],
                    "type": "PASSWORD_SPRAYING"
                })
                break

    return alerts


def detect_multiple_ips_for_user(events, threshold=3, window_minutes=10):
    successful_logins = defaultdict(list)

    for event in events:
        if event["event"] == "SUCCESS_LOGIN":
            successful_logins[event["user"]].append(
                (event["timestamp"], event["ip"])
            )

    alerts = []

    for user, logins in successful_logins.items():
        logins.sort(key=lambda item: item[0])

        left = 0

        for right in range(len(logins)):
            while (
                logins[right][0] - logins[left][0]
            ).total_seconds() > window_minutes * 60:
                left += 1

            window_logins = logins[left:right + 1]

            unique_ips = {
                ip for timestamp, ip in window_logins
            }

            if len(unique_ips) >= threshold:
                alerts.append({
                    "user": user,
                    "ips": sorted(unique_ips),
                    "unique_ips": len(unique_ips),
                    "attempts": len(window_logins),
                    "first_seen": logins[left][0],
                    "last_seen": logins[right][0],
                    "type": "MULTIPLE_IPS_FOR_USER"
                })
                break

    return alerts


