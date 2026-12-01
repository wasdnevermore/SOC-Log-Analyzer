from log_parser import parse_log_line, load_logs


def test_load_logs_file_not_found():
    result = load_logs("missing_file.log")

    assert result == []

def test_parse_valid_log():
    line = (
        "2026-12-01 09:00:01 "
        "FAILED_LOGIN user=admin ip=192.168.1.15"
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["event"] == "FAILED_LOGIN"
    assert result["user"] == "admin"
    assert result["ip"] == "192.168.1.15"
    assert result["ip_version"] == 4
    assert result["is_private"] is True
    assert result["logon_type"] is None

def test_parse_invalid_log():
    line = "THIS IS NOT A VALID LOG"

    result = parse_log_line(line)

    assert result is None


def test_parse_invalid_ip():
    line = (
        "2026-12-01 09:00:01 "
        "FAILED_LOGIN user=admin ip=999.999.999.999"
    )

    result = parse_log_line(line)

def test_parse_public_ip():
    line = "2026-12-01 09:00:01 FAILED_LOGIN user=admin ip=8.8.8.8"

    result = parse_log_line(line)

    assert result is not None
    assert result["ip"] == "8.8.8.8"
    assert result["ip_version"] == 4
    assert result["is_private"] is False

def test_parse_log_with_logon_type():
    line = (
        "2026-12-01 09:00:01 "
        "FAILED_LOGIN user=admin "
        "ip=192.168.1.15 logon_type=10"
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["event"] == "FAILED_LOGIN"
    assert result["user"] == "admin"
    assert result["ip"] == "192.168.1.15"
    assert result["logon_type"] == 10

def test_parse_log_with_utf8_bom():
    line = (
        "\ufeff2026-12-01 09:00:01 "
        "FAILED_LOGIN user=admin "
        "ip=192.168.1.15 logon_type=10"
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["event"] == "FAILED_LOGIN"
    assert result["logon_type"] == 10