from backend.engines.incident_engine import IncidentEngine


def test_incident_grouping():

    engine = IncidentEngine()

    alerts = [

        {
            "rule_id": "SCOPE-THREAT-001",
            "title": "Possible Port Scanning",
            "source_ip": "192.168.1.50",
            "category": "NETWORK",
            "severity": "HIGH",
            "risk_score": 70
        },

        {
            "rule_id": "SCOPE-THREAT-002",
            "title": "High TCP SYN Activity",
            "source_ip": "192.168.1.50",
            "category": "NETWORK",
            "severity": "HIGH",
            "risk_score": 75
        },

        {
            "rule_id": "SCOPE-THREAT-004",
            "title": "Sensitive Service Communication",
            "source_ip": "192.168.1.50",
            "category": "NETWORK",
            "severity": "MEDIUM",
            "risk_score": 45
        },

        {
            "rule_id": "SCOPE-THREAT-001",
            "title": "Possible Port Scanning",
            "source_ip": "192.168.1.60",
            "category": "NETWORK",
            "severity": "HIGH",
            "risk_score": 70
        }
    ]

    result = engine.analyze(alerts)

    summary = result["summary"]

    assert summary["total_incidents"] == 2

    assert summary["total_alerts"] == 4

    assert summary["high_incidents"] == 2

    first_incident = result["incidents"][0]

    assert first_incident["total_alerts"] == 3

    assert first_incident["maximum_risk_score"] == 75

    assert first_incident["severity"] == "HIGH"

    assert first_incident["priority"] == "HIGH"

    assert first_incident["status"] == "OPEN"

    assert "192.168.1.50" in first_incident["source_ips"]


def test_unknown_sources_are_not_grouped():

    engine = IncidentEngine()

    alerts = [

        {
            "rule_id": "TEST-001",
            "severity": "MEDIUM",
            "risk_score": 40
        },

        {
            "rule_id": "TEST-002",
            "severity": "HIGH",
            "risk_score": 65
        }
    ]

    result = engine.analyze(alerts)

    assert result["summary"]["total_incidents"] == 2


def test_invalid_alert_handling():

    engine = IncidentEngine()

    result = engine.analyze([
        None,
        "invalid",
        {
            "rule_id": "TEST-003",
            "source_ip": "192.168.1.10",
            "category": "NETWORK",
            "severity": "LOW",
            "risk_score": 15
        }
    ])

    assert result["summary"]["total_incidents"] == 1

    assert result["summary"]["invalid_alerts"] == 2

    assert result["incidents"][0]["severity"] == "LOW"


def test_empty_alert_list():

    engine = IncidentEngine()

    result = engine.analyze([])

    assert result["summary"]["total_incidents"] == 0

    assert result["summary"]["total_alerts"] == 0

    assert result["incidents"] == []