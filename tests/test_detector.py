from datetime import datetime, timedelta

from detector import (
    detect_brute_force,
    detect_success_after_failures,
    detect_password_spraying,
    detect_multiple_ips_for_user,
    detect_rdp_brute_force
)



def create_event(
    event_type,
    ip,
    seconds,
    user="admin",
    logon_type=None
):
    return {
        "timestamp": datetime(2026, 12, 1, 9, 0, 0)
        + timedelta(seconds=seconds),
        "event": event_type,
        "user": user,
        "ip": ip,
        "logon_type": logon_type
    }


def test_detect_brute_force():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0),
        create_event("FAILED_LOGIN", "192.168.1.15", 5),
        create_event("FAILED_LOGIN", "192.168.1.15", 10),
        create_event("FAILED_LOGIN", "192.168.1.15", 15),
        create_event("FAILED_LOGIN", "192.168.1.15", 20)
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["ip"] == "192.168.1.15"
    assert alerts[0]["type"] == "BRUTE_FORCE"
    assert alerts[0]["attempts"] == 5


def test_no_brute_force():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0),
        create_event("FAILED_LOGIN", "192.168.1.15", 10),
        create_event("FAILED_LOGIN", "192.168.1.15", 20)
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 0


def test_success_after_failures():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0),
        create_event("FAILED_LOGIN", "192.168.1.15", 5),
        create_event("FAILED_LOGIN", "192.168.1.15", 10),
        create_event("SUCCESS_LOGIN", "192.168.1.15", 15)
    ]

    alerts = detect_success_after_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "SUCCESS_AFTER_FAILURES"
    assert alerts[0]["ip"] == "192.168.1.15"
    assert alerts[0]["attempts"] == 3

def test_brute_force_within_time_window():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0),
        create_event("FAILED_LOGIN", "192.168.1.15", 5),
        create_event("FAILED_LOGIN", "192.168.1.15", 10),
        create_event("FAILED_LOGIN", "192.168.1.15", 15),
        create_event("FAILED_LOGIN", "192.168.1.15", 20),
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1

def test_no_brute_force_outside_time_window():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0),
        create_event("FAILED_LOGIN", "192.168.1.15", 60),
        create_event("FAILED_LOGIN", "192.168.1.15", 120),
        create_event("FAILED_LOGIN", "192.168.1.15", 180),
        create_event("FAILED_LOGIN", "192.168.1.15", 360),
    ]

    alerts = detect_brute_force(events)

    assert alerts == []

def test_brute_force_different_ips():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0),
        create_event("FAILED_LOGIN", "192.168.1.15", 5),
        create_event("FAILED_LOGIN", "192.168.1.15", 10),

        create_event("FAILED_LOGIN", "10.0.0.5", 15),
        create_event("FAILED_LOGIN", "10.0.0.5", 20),
    ]

    alerts = detect_brute_force(events)

    assert alerts == []

def test_success_after_failures_different_ips():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0),
        create_event("FAILED_LOGIN", "192.168.1.15", 5),
        create_event("FAILED_LOGIN", "192.168.1.15", 10),

        create_event("SUCCESS_LOGIN", "10.0.0.5", 15),
    ]

    alerts = detect_success_after_failures(events)

    assert alerts == []

def test_success_after_failures_different_users():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0, user="admin"),
        create_event("FAILED_LOGIN", "192.168.1.15", 5, user="admin"),
        create_event("FAILED_LOGIN", "192.168.1.15", 10, user="admin"),
        create_event("SUCCESS_LOGIN", "192.168.1.15", 15, user="guest"),
    ]

    alerts = detect_success_after_failures(events)

    assert alerts == []


def test_detect_password_spraying():
    events = [
        {
            "event": "FAILED_LOGIN",
            "ip": "192.168.1.100",
            "user": "admin",
            "timestamp": datetime(2025, 1, 1, 10, 0)
        },
        {
            "event": "FAILED_LOGIN",
            "ip": "192.168.1.100",
            "user": "john",
            "timestamp": datetime(2025, 1, 1, 10, 1)
        },
        {
            "event": "FAILED_LOGIN",
            "ip": "192.168.1.100",
            "user": "maria",
            "timestamp": datetime(2025, 1, 1, 10, 2)
        },
        {
            "event": "FAILED_LOGIN",
            "ip": "192.168.1.100",
            "user": "alex",
            "timestamp": datetime(2025, 1, 1, 10, 3)
        },
        {
            "event": "FAILED_LOGIN",
            "ip": "192.168.1.100",
            "user": "david",
            "timestamp": datetime(2025, 1, 1, 10, 4)
        }
    ]

    alerts = detect_password_spraying(events)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "PASSWORD_SPRAYING"
    assert alerts[0]["unique_users"] == 5
    assert alerts[0]["attempts"] == 5


def test_no_password_spraying():
    events = [
        {
            "event": "FAILED_LOGIN",
            "ip": "192.168.1.100",
            "user": "admin",
            "timestamp": datetime(2025, 1, 1, 10, 0)
        },
        {
            "event": "FAILED_LOGIN",
            "ip": "192.168.1.100",
            "user": "john",
            "timestamp": datetime(2025, 1, 1, 10, 1)
        },
        {
            "event": "FAILED_LOGIN",
            "ip": "192.168.1.100",
            "user": "maria",
            "timestamp": datetime(2025, 1, 1, 10, 2)
        }
    ]

    alerts = detect_password_spraying(events)

    assert alerts == []


def test_detect_multiple_ips_for_user():
    events = [
        create_event("SUCCESS_LOGIN", "192.168.1.10", 0, user="john"),
        create_event("SUCCESS_LOGIN", "192.168.1.20", 30, user="john"),
        create_event("SUCCESS_LOGIN", "192.168.1.30", 60, user="john")
    ]

    alerts = detect_multiple_ips_for_user(events)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "MULTIPLE_IPS_FOR_USER"
    assert alerts[0]["user"] == "john"
    assert alerts[0]["unique_ips"] == 3


def test_no_multiple_ips_for_user():
    events = [
        create_event("SUCCESS_LOGIN", "192.168.1.10", 0, user="john"),
        create_event("SUCCESS_LOGIN", "192.168.1.20", 30, user="john")
    ]

    alerts = detect_multiple_ips_for_user(events)

    assert alerts == []


def test_no_brute_force_for_different_users():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.100", 0, user="admin"),
        create_event("FAILED_LOGIN", "192.168.1.100", 5, user="john"),
        create_event("FAILED_LOGIN", "192.168.1.100", 10, user="maria"),
        create_event("FAILED_LOGIN", "192.168.1.100", 15, user="alex"),
        create_event("FAILED_LOGIN", "192.168.1.100", 20, user="david")
    ]

    alerts = detect_brute_force(events)

    assert alerts == []


def test_password_spraying_not_detected_as_brute_force():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.100", 0, user="admin"),
        create_event("FAILED_LOGIN", "192.168.1.100", 5, user="john"),
        create_event("FAILED_LOGIN", "192.168.1.100", 10, user="maria"),
        create_event("FAILED_LOGIN", "192.168.1.100", 15, user="alex"),
        create_event("FAILED_LOGIN", "192.168.1.100", 20, user="david")
    ]

    brute_force_alerts = detect_brute_force(events)
    spraying_alerts = detect_password_spraying(events)

    assert brute_force_alerts == []
    assert len(spraying_alerts) == 1
    assert spraying_alerts[0]["type"] == "PASSWORD_SPRAYING"

def test_detect_rdp_brute_force():
    events = [
        create_event(
            "FAILED_LOGIN",
            "192.168.1.15",
            0,
            logon_type=10
        ),
        create_event(
            "FAILED_LOGIN",
            "192.168.1.15",
            5,
            logon_type=10
        ),
        create_event(
            "FAILED_LOGIN",
            "192.168.1.15",
            10,
            logon_type=10
        ),
        create_event(
            "FAILED_LOGIN",
            "192.168.1.15",
            15,
            logon_type=10
        ),
        create_event(
            "FAILED_LOGIN",
            "192.168.1.15",
            20,
            logon_type=10
        )
    ]

    alerts = detect_rdp_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "RDP_BRUTE_FORCE"
    assert alerts[0]["ip"] == "192.168.1.15"
    assert alerts[0]["user"] == "admin"
    assert alerts[0]["attempts"] == 5

def test_no_rdp_brute_force_for_network_logins():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0, logon_type=3),
        create_event("FAILED_LOGIN", "192.168.1.15", 5, logon_type=3),
        create_event("FAILED_LOGIN", "192.168.1.15", 10, logon_type=3),
        create_event("FAILED_LOGIN", "192.168.1.15", 15, logon_type=3),
        create_event("FAILED_LOGIN", "192.168.1.15", 20, logon_type=3)
    ]

    alerts = detect_rdp_brute_force(events)

    assert alerts == []

def test_no_rdp_brute_force_below_threshold():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.15", 0, logon_type=10),
        create_event("FAILED_LOGIN", "192.168.1.15", 5, logon_type=10),
        create_event("FAILED_LOGIN", "192.168.1.15", 10, logon_type=10),
        create_event("FAILED_LOGIN", "192.168.1.15", 15, logon_type=10)
    ]

    alerts = detect_rdp_brute_force(events)

    assert alerts == []

def test_regular_brute_force_ignores_rdp_events():
    events = [
        create_event("FAILED_LOGIN", "192.168.1.50", 0, logon_type=10),
        create_event("FAILED_LOGIN", "192.168.1.50", 5, logon_type=10),
        create_event("FAILED_LOGIN", "192.168.1.50", 10, logon_type=10),
        create_event("FAILED_LOGIN", "192.168.1.50", 15, logon_type=10),
        create_event("FAILED_LOGIN", "192.168.1.50", 20, logon_type=10)
    ]

    alerts = detect_brute_force(events)

    assert alerts == []