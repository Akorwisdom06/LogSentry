
from datetime import datetime, timedelta

from logsentry import detect_brute_force


# Test 1: Five failed attempts within two minutes
def test_detects_brute_force():
    start = datetime(2026, 11, 26, 9, 40, 0)

    failed_attempts = {
        "192.168.1.99": [
            start,
            start + timedelta(seconds=20),
            start + timedelta(seconds=40),
            start + timedelta(seconds=60),
            start + timedelta(seconds=90)
        ]
    }

    alerts = detect_brute_force(failed_attempts)

    assert len(alerts) == 1
    assert alerts[0]["ip"] == "192.168.1.99"


# Test 2: Four failed attempts should not trigger an alert
def test_four_attempts_no_alert():
    start = datetime(2026, 11, 26, 9, 40, 0)

    failed_attempts = {
        "192.168.1.10": [
            start,
            start + timedelta(seconds=20),
            start + timedelta(seconds=40),
            start + timedelta(seconds=60)
        ]
    }

    alerts = detect_brute_force(failed_attempts)

    assert len(alerts) == 0


# Test 3: Five attempts spread over one hour should not trigger
def test_attempts_spread_over_one_hour():
    start = datetime(2026, 11, 26, 9, 0, 0)

    failed_attempts = {
        "192.168.1.20": [
            start,
            start + timedelta(minutes=15),
            start + timedelta(minutes=30),
            start + timedelta(minutes=45),
            start + timedelta(minutes=60)
        ]
    }

    alerts = detect_brute_force(failed_attempts)

    assert len(alerts) == 0


# Test 4: Six failed attempts within two minutes should trigger
def test_six_attempts_trigger_alert():
    start = datetime(2026, 11, 26, 9, 40, 0)

    failed_attempts = {
        "192.168.1.30": [
            start + timedelta(seconds=i * 10)
            for i in range(6)
        ]
    }

    alerts = detect_brute_force(failed_attempts)

    assert len(alerts) == 1
    assert alerts[0]["attempts"] == 5


# Test 5: A custom threshold should work
def test_custom_threshold():
    start = datetime(2026, 11, 26, 9, 40, 0)

    failed_attempts = {
        "192.168.1.40": [
            start,
            start + timedelta(seconds=20),
            start + timedelta(seconds=40)
        ]
    }

    alerts = detect_brute_force(
        failed_attempts,
        threshold=3,
        window_minutes=2
    )

    assert len(alerts) == 1
