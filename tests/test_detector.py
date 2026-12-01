from datetime import datetime, timedelta

from detector import (
    detect_brute_force,
    detect_success_after_failures
)


def create_event(event_type, ip, seconds):
    return {
        "timestamp": datetime(2026, 12, 1, 9, 0, 0)
        + timedelta(seconds=seconds),
        "event": event_type,
        "user": "admin",
        "ip": ip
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