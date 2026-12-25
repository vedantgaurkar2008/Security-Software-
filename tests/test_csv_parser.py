from backend.engines.csv_parser import WiresharkCSVParser


def test_parser_reads_sample_csv():

    parser = WiresharkCSVParser()

    result = parser.parse("data/sample_capture.csv")

    assert result["total_packets"] == 5

    assert result["packets"][0]["source_ip"] == "192.168.1.10"

    assert result["packets"][0]["protocol"] == "DNS"

    assert result["packets"][1]["destination_ip"] == "142.250.183.14"