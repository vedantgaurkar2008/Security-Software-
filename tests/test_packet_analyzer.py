from backend.engines.csv_parser import WiresharkCSVParser
from backend.engines.packet_analyzer import PacketAnalyzer


def test_packet_analyzer():

    parser = WiresharkCSVParser()
    analyzer = PacketAnalyzer()

    parsed_data = parser.parse("data/sample_capture.csv")

    result = analyzer.analyze(parsed_data["packets"])

    summary = result["summary"]

    # Packet statistics
    assert summary["total_packets"] == 5

    # Total packet bytes
    assert summary["total_bytes"] == 432

    # Unique IP addresses
    assert summary["unique_ips"] == 4

    # Protocol detection
    assert "DNS" in result["protocol_distribution"]
    assert "TCP" in result["protocol_distribution"]

    # Top source IP
    assert result["top_sources"][0]["ip"] == "192.168.1.10"

    # Protocol packet count
    assert result["protocol_distribution"]["TCP"]["packets"] == 2