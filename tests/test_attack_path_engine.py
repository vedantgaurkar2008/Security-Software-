from backend.engines.attack_path_engine import AttackPathEngine


def create_sample_graph():

    return {

        "nodes": [
            {
                "ip": "192.168.1.10",
                "classification": "PRIVATE"
            },
            {
                "ip": "192.168.1.20",
                "classification": "PRIVATE"
            },
            {
                "ip": "142.250.183.14",
                "classification": "PUBLIC"
            }
        ],

        "edges": [

            {
                "source": "192.168.1.10",
                "destination": "192.168.1.20",
                "packets": 2,
                "bytes": 120,
                "protocols": {
                    "TCP": 2
                }
            },

            {
                "source": "192.168.1.20",
                "destination": "142.250.183.14",
                "packets": 3,
                "bytes": 240,
                "protocols": {
                    "TCP": 2,
                    "TLS": 1
                }
            }

        ]

    }


def test_attack_path_detection():

    engine = AttackPathEngine()

    graph_data = create_sample_graph()

    alerts = [

        {
            "source_ip": "192.168.1.10",
            "severity": "HIGH",
            "risk_score": 75,
            "rule_id": "SCOPE-THREAT-001"
        }

    ]

    result = engine.analyze(graph_data, alerts)

    summary = result["summary"]

    assert summary["total_paths"] == 1

    assert summary["unique_alert_sources"] == 1

    assert summary["public_destinations"] == 1

    path = result["paths"][0]

    assert path["source_ip"] == "192.168.1.10"

    assert path["destination_ip"] == "142.250.183.14"

    assert path["hops"] == 2

    assert path["severity"] == "HIGH"

    assert path["risk_score"] == 75

    assert path["total_packets"] == 5

    assert path["total_bytes"] == 360

    assert path["protocols"]["TCP"] == 4

    assert path["protocols"]["TLS"] == 1


def test_no_alerts():

    engine = AttackPathEngine()

    result = engine.analyze(
        create_sample_graph(),
        []
    )

    assert result["summary"]["total_paths"] == 0

    assert result["paths"] == []


def test_unknown_alert_source():

    engine = AttackPathEngine()

    alerts = [

        {
            "source_ip": "10.10.10.10",
            "severity": "HIGH",
            "risk_score": 70
        }

    ]

    result = engine.analyze(
        create_sample_graph(),
        alerts
    )

    assert result["summary"]["total_paths"] == 0


def test_multiple_alerts_same_source():

    engine = AttackPathEngine()

    alerts = [

        {
            "source_ip": "192.168.1.10",
            "severity": "MEDIUM",
            "risk_score": 40,
            "rule_id": "RULE-001"
        },

        {
            "source_ip": "192.168.1.10",
            "severity": "CRITICAL",
            "risk_score": 90,
            "rule_id": "RULE-002"
        }

    ]

    result = engine.analyze(
        create_sample_graph(),
        alerts
    )

    assert result["summary"]["total_paths"] == 1

    path = result["paths"][0]

    assert path["severity"] == "CRITICAL"

    assert path["risk_score"] == 90

    assert path["alert_count"] == 2

    assert len(path["rules"]) == 2