from backend.engines.csv_parser import WiresharkCSVParser
from backend.engines.protocol_analyzer import ProtocolAnalyzer


def test_protocol_analyzer():

    parser = WiresharkCSVParser()
    analyzer = ProtocolAnalyzer()

    parsed_data = parser.parse("data/sample_capture.csv")

    result = analyzer.analyze(parsed_data["packets"])

    summary = result["summary"]

    # Total packets
    assert summary["total_packets"] == 5

    # Protocol counts
    assert summary["dns_packets"] == 1
    assert summary["tcp_packets"] == 2
    assert summary["tls_packets"] == 1

    # TCP flag extraction
    assert result["tcp_flags"]["SYN"] == 2
    assert result["tcp_flags"]["ACK"] == 1

    # Service identification
    assert result["service_distribution"]["HTTPS"] == 2

    # DNS records
    assert len(result["dns_records"]) == 1

    # TLS events
    assert len(result["tls_events"]) == 1

    assert (
        result["tls_events"][0]["event_type"]
        == "CLIENT_HELLO"
    )