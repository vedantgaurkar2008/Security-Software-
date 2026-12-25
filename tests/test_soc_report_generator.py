from pathlib import Path

from backend.engines.soc_report_generator import SOCReportGenerator


def test_soc_report_generation(tmp_path):

    engine = SOCReportGenerator(
        output_directory=tmp_path
    )

    analysis = {

        "packet_analysis": {
            "summary": {
                "total_packets": 5,
                "total_bytes": 432
            }
        },

        "traffic_analysis": {
            "summary": {
                "total_conversations": 4,
                "unique_communicating_ips": 4,
                "internal_ip_count": 3,
                "external_ip_count": 1
            }
        },

        "protocol_analysis": {
            "summary": {
                "protocol_distribution": {
                    "TCP": 2,
                    "DNS": 1,
                    "TLS": 1,
                    "ICMP": 1
                }
            }
        },

        "threat_analysis": {
            "summary": {
                "total_alerts": 1
            },
            "alerts": [
                {
                    "rule_id": "SCOPE-THREAT-001",
                    "source_ip": "192.168.1.10",
                    "severity": "HIGH",
                    "risk_score": 75
                }
            ]
        },

        "severity_analysis": {
            "summary": {
                "critical": 0,
                "high": 1,
                "medium": 0,
                "low": 0
            }
        },

        "incident_analysis": {
            "summary": {
                "total_incidents": 1
            },
            "incidents": [
                {
                    "incident_id": "INC-001",
                    "source_ip": "192.168.1.10",
                    "severity": "HIGH",
                    "status": "OPEN"
                }
            ]
        },

        "graph_analysis": {
            "summary": {
                "total_nodes": 4,
                "total_edges": 3,
                "connected_components": 1
            }
        },

        "attack_path_analysis": {
            "summary": {
                "total_paths": 1
            },
            "paths": [
                {
                    "source_ip": "192.168.1.10",
                    "destination_ip": "142.250.183.14",
                    "hops": 1,
                    "severity": "HIGH"
                }
            ]
        },

        "response_analysis": {
            "responses": [
                {
                    "title": "Possible Port Scanning",
                    "recommended_actions": [
                        "Investigate the source IP address."
                    ]
                }
            ]
        }

    }

    output = engine.generate(analysis)

    report_path = Path(output)

    assert report_path.exists()

    assert report_path.suffix == ".pdf"

    assert report_path.stat().st_size > 0


def test_empty_analysis(tmp_path):

    engine = SOCReportGenerator(
        output_directory=tmp_path
    )

    output = engine.generate({})

    report_path = Path(output)

    assert report_path.exists()

    assert report_path.stat().st_size > 0


def test_invalid_analysis(tmp_path):

    engine = SOCReportGenerator(
        output_directory=tmp_path
    )

    try:

        engine.generate([])

    except TypeError:

        assert True

    else:

        assert False, "Expected TypeError for invalid analysis"


def test_invalid_filename(tmp_path):

    engine = SOCReportGenerator(
        output_directory=tmp_path
    )

    try:

        engine.generate(
            {},
            filename="../outside.pdf"
        )

    except ValueError:

        assert True

    else:

        assert False, "Expected ValueError for invalid filename"