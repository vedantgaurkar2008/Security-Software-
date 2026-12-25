from pathlib import Path

from backend.core.pipeline import SCOPEPipeline


def test_scope_pipeline():

    pipeline = SCOPEPipeline(
        report_directory="reports"
    )

    sample_file = Path("data/sample_capture.csv")

    assert sample_file.exists()

    result = pipeline.analyze_file(sample_file)

    assert "file_information" in result

    assert "packet_analysis" in result

    assert "traffic_analysis" in result

    assert "protocol_analysis" in result

    assert "reconstruction_analysis" in result

    assert "threat_analysis" in result

    assert "severity_analysis" in result

    assert "incident_analysis" in result

    assert "graph_analysis" in result

    assert "attack_path_analysis" in result

    assert "response_analysis" in result

    assert result["file_information"]["total_packets"] == 5

    assert result["packet_analysis"]["summary"]["total_packets"] == 5


def test_scope_report_generation():

    pipeline = SCOPEPipeline(
        report_directory="reports"
    )

    result = pipeline.analyze_file(
        "data/sample_capture.csv"
    )

    report_path = pipeline.generate_report(
        result,
        filename="SCOPE_Integration_Test.pdf"
    )

    assert Path(report_path).exists()

    assert Path(report_path).stat().st_size > 0