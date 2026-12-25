from backend.engines.csv_parser import WiresharkCSVParser
from backend.engines.graph_builder import GraphBuilder


def test_graph_builder():

    parser = WiresharkCSVParser()

    parsed = parser.parse("data/sample_capture.csv")

    engine = GraphBuilder()

    result = engine.build(parsed["packets"])

    summary = result["summary"]

    # Summary validation
    assert summary["total_packets"] == 5

    assert summary["total_bytes"] == 432

    assert summary["total_nodes"] == 4

    assert summary["total_edges"] == 3

    assert summary["private_nodes"] == 3

    assert summary["public_nodes"] == 1

    assert summary["connected_components"] == 1

    assert summary["invalid_packets"] == 0

    # Graph structure validation
    assert len(result["nodes"]) == 4

    assert len(result["edges"]) == 3

    assert len(result["components"]) == 1

    # Public IP classification
    public_nodes = [
        node
        for node in result["nodes"]
        if node["classification"] == "PUBLIC"
    ]

    assert len(public_nodes) == 1

    assert public_nodes[0]["ip"] == "142.250.183.14"

    # Communication relationship validation
    communication_edges = [
        edge
        for edge in result["edges"]
        if {
            edge["source"],
            edge["destination"]
        } == {
            "192.168.1.10",
            "142.250.183.14"
        }
    ]

    assert len(communication_edges) == 1

    edge = communication_edges[0]

    assert edge["packets"] == 3

    assert edge["bytes"] == 260

    assert edge["protocols"]["TCP"] == 2

    assert edge["protocols"]["TLS"] == 1


def test_empty_graph():

    engine = GraphBuilder()

    result = engine.build([])

    assert result["summary"]["total_nodes"] == 0

    assert result["summary"]["total_edges"] == 0

    assert result["summary"]["total_packets"] == 0

    assert result["components"] == []


def test_invalid_packet_handling():

    engine = GraphBuilder()

    packets = [
        None,
        {"source_ip": "192.168.1.10"},
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "protocol": "TCP",
            "length": 60
        }
    ]

    result = engine.build(packets)

    assert result["summary"]["invalid_packets"] == 2

    assert result["summary"]["total_nodes"] == 2

    assert result["summary"]["total_edges"] == 1