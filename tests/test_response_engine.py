from backend.engines.response_engine import ResponseEngine


def test_response_generation():

    engine = ResponseEngine()

    alert = {
        "alert_id": "ALT-001",
        "rule_id": "SCOPE-THREAT-001",
        "source_ip": "192.168.1.10",
        "severity": "HIGH",
        "risk_score": 75,
        "confidence": "MEDIUM"
    }

    result = engine.generate_response(alert)

    assert result["alert_id"] == "ALT-001"
    assert result["severity"] == "HIGH"
    assert result["priority"] == "HIGH"
    assert result["source_ip"] == "192.168.1.10"
    assert len(result["recommended_actions"]) > 0
    assert result["execution_status"] == "NOT_EXECUTED"
    assert result["requires_analyst_review"] is True


def test_severity_priority():

    engine = ResponseEngine()

    assert engine.get_priority("CRITICAL") == "IMMEDIATE"
    assert engine.get_priority("HIGH") == "HIGH"
    assert engine.get_priority("MEDIUM") == "MODERATE"
    assert engine.get_priority("LOW") == "LOW"
    assert engine.get_priority("UNKNOWN") == "UNCLASSIFIED"


def test_multiple_alerts():

    engine = ResponseEngine()

    alerts = [
        {
            "rule_id": "SCOPE-THREAT-001",
            "source_ip": "192.168.1.10",
            "severity": "LOW"
        },
        {
            "rule_id": "SCOPE-THREAT-002",
            "source_ip": "192.168.1.20",
            "severity": "CRITICAL"
        },
        {
            "rule_id": "SCOPE-THREAT-003",
            "source_ip": "192.168.1.30",
            "severity": "MEDIUM"
        }
    ]

    result = engine.analyze(alerts)

    assert result["summary"]["total_alerts"] == 3
    assert result["summary"]["critical"] == 1
    assert result["summary"]["medium"] == 1
    assert result["summary"]["low"] == 1
    assert result["responses"][0]["severity"] == "CRITICAL"


def test_unknown_rule():

    engine = ResponseEngine()

    alert = {
        "rule_id": "UNKNOWN-RULE",
        "source_ip": "192.168.1.10",
        "severity": "HIGH"
    }

    result = engine.generate_response(alert)

    assert result["title"] == "General Security Alert"
    assert len(result["recommended_actions"]) > 0


def test_empty_alerts():

    engine = ResponseEngine()

    result = engine.analyze([])

    assert result["summary"]["total_alerts"] == 0
    assert result["responses"] == []
    assert result["execution_policy"]["automatic_execution"] is False
    