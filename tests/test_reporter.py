import json

from reporter import save_report


def test_save_report(tmp_path):
    events = [
        {
            "event": "SUCCESS_LOGIN",
            "user": "admin",
            "ip": "192.168.1.15"
        },
        {
            "event": "FAILED_LOGIN",
            "user": "admin",
            "ip": "192.168.1.15"
        }
    ]

    alerts = []

    output_path = tmp_path / "report.json"

    save_report(events, alerts, str(output_path))

    assert output_path.exists()

    with open(output_path, "r", encoding="utf-8") as file:
        report = json.load(file)

    assert report["summary"]["total_events"] == 2
    assert report["summary"]["successful_logins"] == 1
    assert report["summary"]["failed_logins"] == 1
    assert report["summary"]["total_alerts"] == 0

from reporter import save_txt_report


def test_save_txt_report(tmp_path):
    events = [
        {
            "event": "SUCCESS_LOGIN",
            "user": "admin",
            "ip": "192.168.1.15"
        },
        {
            "event": "FAILED_LOGIN",
            "user": "admin",
            "ip": "192.168.1.15"
        }
    ]

    alerts = []

    output_path = tmp_path / "report.txt"

    save_txt_report(events, alerts, str(output_path))

    assert output_path.exists()

    with open(output_path, "r", encoding="utf-8") as file:
        report = file.read()

    assert "SOC LOG ANALYZER REPORT" in report
    assert "Total events: 2" in report
    assert "Successful logins: 1" in report
    assert "Failed logins: 1" in report

from reporter import save_report



def test_save_report_handles_os_error(tmp_path, capsys, monkeypatch):
    import reporter

    events = []
    alerts = []

    output_path = tmp_path / "report.json"

    def raise_os_error(path):
        raise OSError("Permission denied")

    monkeypatch.setattr(
        reporter,
        "prepare_output_directory",
        raise_os_error
    )

    save_report(events, alerts, str(output_path))

    captured = capsys.readouterr()

    assert "[ERROR] Failed to save JSON report" in captured.out
    assert "Permission denied" in captured.out



def test_save_txt_report_handles_os_error(tmp_path, capsys, monkeypatch):
    import reporter

    events = []
    alerts = []

    output_path = tmp_path / "report.txt"

    def raise_os_error(path):
        raise OSError("Permission denied")

    monkeypatch.setattr(
        reporter,
        "prepare_output_directory",
        raise_os_error
    )

    reporter.save_txt_report(events, alerts, str(output_path))

    captured = capsys.readouterr()

    assert "[ERROR] Failed to save TXT report" in captured.out
    assert "Permission denied" in captured.out


def test_txt_report_includes_severity(tmp_path):
    events = []

    alerts = [
        {
            "type": "BRUTE_FORCE",
            "ip": "192.168.1.15",
            "attempts": 5,
            "severity": "MEDIUM"
        }
    ]

    output_path = tmp_path / "report.txt"

    save_txt_report(events, alerts, str(output_path))

    report = output_path.read_text(encoding="utf-8")

    assert "Severity: MEDIUM" in report
    assert "Type: BRUTE_FORCE" in report

def test_txt_report_includes_rdp_description(tmp_path):
    events = []

    alerts = [
        {
            "type": "RDP_BRUTE_FORCE",
            "ip": "192.168.1.50",
            "user": "admin",
            "attempts": 5,
            "severity": "MEDIUM"
        }
    ]

    output_path = tmp_path / "rdp_report.txt"

    save_txt_report(events, alerts, str(output_path))

    report = output_path.read_text(encoding="utf-8")

    assert "Type: RDP_BRUTE_FORCE" in report
    assert "Description: Multiple failed Remote Desktop login attempts detected." in report
