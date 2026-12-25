from backend.engines.csv_parser import WiresharkCSVParser
from backend.engines.reconstruction_engine import ReconstructionEngine


def test_reconstruction_engine():

    parser = WiresharkCSVParser()

    parsed = parser.parse("data/sample_capture.csv")

    engine = ReconstructionEngine()

    result = engine.reconstruct(parsed["packets"])

    summary = result["summary"]

    assert summary["total_packets"] == 5

    assert summary["total_conversations"] == 4

    assert summary["bidirectional_conversations"] == 1

    assert summary["invalid_packets"] == 0

    assert summary["total_bytes"] == 432

    tcp_conversations = [
        conversation
        for conversation in result["conversations"]
        if conversation["protocol"] == "TCP"
    ]

    assert len(tcp_conversations) == 1

    tcp = tcp_conversations[0]

    assert tcp["total_packets"] == 2

    assert tcp["total_bytes"] == 132

    assert tcp["bidirectional"] is True

    assert tcp["a_to_b_packets"] == 1

    assert tcp["b_to_a_packets"] == 1

    assert len(tcp["timeline"]) == 2