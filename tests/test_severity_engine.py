from backend.engines.csv_parser import WiresharkCSVParser
from backend.engines.threat_detection import ThreatDetectionEngine
from backend.engines.severity_engine import SeverityEngine


def test_severity_engine_with_sample_data():

    parser = WiresharkCSVParser()

    parsed = parser.parse("data/sample_capture.csv")

    detector = ThreatDetectionEngine()

    detection_result = detector.analyze(
        parsed["packets"]
    )

    engine = SeverityEngine()

    result = engine.analyze(
        detection_result["alerts"]
    )

    assert result["summary"]["total_alerts"] == 0

    assert result["summary"]["critical_alerts"] == 0

    assert result["summary"]["high_alerts"] == 0

    assert result["summary"]["medium_alerts"] == 0

    assert result["summary"]["average_risk_score"] == 0


def test_severity_classification():

    engine = SeverityEngine()

    assert engine.classify_severity(90) == "CRITICAL"

    assert engine.classify_severity(70) == "HIGH"

    assert engine.classify_severity(45) == "MEDIUM"

    assert engine.classify_severity(20) == "LOW"


def test_alert_scoring():

    engine = SeverityEngine()

    alerts = [
        {
            "rule_id": "SCOPE-THREAT-001",
            "title": "Possible Port Scanning",
            "severity": "HIGH",
            "source_ip": "192.168.1.10",
            "evidence": {
                "unique_ports": 15
            }
        },
        {
            "rule_id": "SCOPE-THREAT-003",
            "title": "High ICMP Activity",
            "severity": "MEDIUM",
            "source_ip": "192.168.1.20",
            "evidence": {
                "icmp_packets": 150
            }
        }
    ]

    result = engine.analyze(alerts)

    assert result["summary"]["total_alerts"] == 2

    assert result["summary"]["high_alerts"] == 1

    assert result["summary"]["medium_alerts"] == 1

    assert result["alerts"][0]["risk_score"] == 70

    assert result["alerts"][0]["severity"] == "HIGH"

    assert result["alerts"][0]["priority"] == "HIGH"

    assert result["alerts"][0]["confidence"] == "MEDIUM"


def test_invalid_alert_handling():

    engine = SeverityEngine()

    result = engine.analyze([
        None,
        "invalid alert",
        {
            "rule_id": "UNKNOWN",
            "severity": "LOW",
            "evidence": {}
        }
    ])

    assert result["summary"]["total_alerts"] == 1

    assert result["summary"]["invalid_alerts"] == 2

    assert result["alerts"][0]["severity"] == "LOW"