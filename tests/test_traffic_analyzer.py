from backend.engines.csv_parser import WiresharkCSVParser
from backend.engines.traffic_analyzer import TrafficAnalyzer


def test_traffic_analyzer():

    parser = WiresharkCSVParser()

    parsed = parser.parse("data/sample_capture.csv")

    engine = TrafficAnalyzer()

    result = engine.analyze(parsed["packets"])

    summary = result["summary"]

    # Summary validation
    assert summary["total_conversations"] == 4

    assert summary["total_conversation_packets"] == 5

    assert summary["unique_communicating_ips"] == 4

    assert summary["total_conversation_bytes"] == 432

    assert summary["missing_endpoint_records"] == 0

    assert summary["invalid_records"] == 0

    # Result structure validation
    assert isinstance(result["top_conversations"], list)

    assert isinstance(result["source_traffic"], list)

    assert isinstance(result["destination_traffic"], list)

    assert isinstance(result["ip_classification"], dict)

    # TCP conversation validation
    tcp_conversations = [
        conversation
        for conversation in result["top_conversations"]
        if conversation["protocol"] == "TCP"
    ]

    assert len(tcp_conversations) == 1

    tcp = tcp_conversations[0]

    assert tcp["total_packets"] == 2

    assert tcp["total_bytes"] == 132

    assert tcp["a_to_b_packets"] == 1

    assert tcp["b_to_a_packets"] == 1


def test_ip_classification():

    engine = TrafficAnalyzer()

    assert engine.classify_ip("192.168.1.10") == "PRIVATE"

    assert engine.classify_ip("142.250.183.14") == "PUBLIC"

    assert engine.classify_ip("invalid-ip") == "INVALID"