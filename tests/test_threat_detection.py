from backend.engines.csv_parser import WiresharkCSVParser
from backend.engines.threat_detection import ThreatDetectionEngine


def test_threat_detection_engine():

    parser = WiresharkCSVParser()

    parsed = parser.parse("data/sample_capture.csv")

    engine = ThreatDetectionEngine()

    result = engine.analyze(parsed["packets"])

    summary = result["summary"]

    assert summary["total_alerts"] == 0

    assert summary["critical_alerts"] == 0

    assert summary["high_alerts"] == 0

    assert summary["medium_alerts"] == 0

    assert summary["external_communications"] == 3

    assert isinstance(result["alerts"], list)

    assert isinstance(
        result["external_communications"],
        list
    )


def test_port_scan_detection():

    engine = ThreatDetectionEngine(
        port_scan_threshold=3
    )

    packets = []

    for port in [21, 22, 23, 80]:

        packets.append({
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "source_port": 50000,
            "destination_port": port,
            "protocol": "TCP",
            "length": 60,
            "info": "SYN"
        })

    result = engine.analyze(packets)

    assert result["summary"]["total_alerts"] >= 1

    assert any(
        alert["rule_id"] == "SCOPE-THREAT-001"
        for alert in result["alerts"]
    )


def test_syn_activity_detection():

    engine = ThreatDetectionEngine(
        syn_threshold=3
    )

    packets = []

    for _ in range(5):

        packets.append({
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "protocol": "TCP",
            "length": 60,
            "info": "[SYN]"
        })

    result = engine.analyze(packets)

    assert any(
        alert["rule_id"] == "SCOPE-THREAT-002"
        for alert in result["alerts"]
    )