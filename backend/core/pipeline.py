from pathlib import Path

from backend.engines.csv_parser import WiresharkCSVParser
from backend.engines.packet_analyzer import PacketAnalyzer
from backend.engines.traffic_analyzer import TrafficAnalyzer
from backend.engines.protocol_analyzer import ProtocolAnalyzer
from backend.engines.reconstruction_engine import ReconstructionEngine
from backend.engines.threat_detection import ThreatDetectionEngine
from backend.engines.severity_engine import SeverityEngine
from backend.engines.incident_engine import IncidentEngine
from backend.engines.graph_builder import GraphBuilder
from backend.engines.attack_path_engine import AttackPathEngine
from backend.engines.response_engine import ResponseEngine
from backend.engines.soc_report_generator import SOCReportGenerator


class SCOPEPipeline:
    """
    SCOPE - Central Analysis Pipeline

    Coordinates all SCOPE analysis engines and
    combines their outputs into one analysis result.
    """

    def __init__(self, report_directory="reports"):

        self.csv_parser = WiresharkCSVParser()
        self.packet_analyzer = PacketAnalyzer()
        self.traffic_analyzer = TrafficAnalyzer()
        self.protocol_analyzer = ProtocolAnalyzer()
        self.reconstruction_engine = ReconstructionEngine()
        self.threat_detection = ThreatDetectionEngine()
        self.severity_engine = SeverityEngine()
        self.incident_engine = IncidentEngine()
        self.graph_builder = GraphBuilder()
        self.attack_path_engine = AttackPathEngine()
        self.response_engine = ResponseEngine()

        self.report_generator = SOCReportGenerator(
            output_directory=report_directory
        )

    def analyze_file(self, csv_path):

        csv_path = Path(csv_path)

        if not csv_path.exists():
            raise FileNotFoundError(
                f"Capture file not found: {csv_path}"
            )

        # 1. Parse Wireshark CSV.
        parsed_data = self.csv_parser.parse(csv_path)

        packets = parsed_data["packets"]

        # 2. Packet analysis.
        packet_results = self.packet_analyzer.analyze(
            packets
        )

        # 3. Traffic analysis.
        traffic_results = self.traffic_analyzer.analyze(
            packets
        )

                # 4. Protocol analysis.
        protocol_results = self.protocol_analyzer.analyze(
            packets
        )

        # 5. Conversation reconstruction.
        reconstruction_results = self.reconstruction_engine.reconstruct(
            packets
        )

        # 6. Threat detection.
        threat_results = self.threat_detection.analyze(
            packets
        )

        alerts = threat_results.get("alerts", [])

        # 7. Severity assessment.
        severity_results = self.severity_engine.analyze(
            alerts
        )

        enriched_alerts = severity_results.get(
            "alerts", alerts
        )

        # 8. Incident correlation.
        incident_results = self.incident_engine.analyze(
            enriched_alerts
        )

        # 9. Network graph construction.
        graph_results = self.graph_builder.build(
            packets
        )

        # 10. Potential communication path analysis.
        attack_path_results = self.attack_path_engine.analyze(
            graph_results,
            enriched_alerts
        )

        # 11. Defensive response recommendations.
        response_results = self.response_engine.analyze(
            enriched_alerts
        )

        # 12. Combine all analysis results.
        analysis = {

            "file_information": {
                "filename": parsed_data["filename"],
                "total_packets": parsed_data["total_packets"],
                "warnings": parsed_data.get("warnings", [])
            },

            "packet_analysis": packet_results,

            "traffic_analysis": traffic_results,

            "protocol_analysis": protocol_results,

            "reconstruction_analysis": reconstruction_results,

            "threat_analysis": {
                **threat_results,
                "alerts": enriched_alerts
            },

            "severity_analysis": severity_results,

            "incident_analysis": incident_results,

            "graph_analysis": graph_results,

            "attack_path_analysis": attack_path_results,

            "response_analysis": response_results

        }

        return analysis

    def generate_report(self, analysis, filename=None):

        return self.report_generator.generate(
            analysis,
            filename=filename
        )