from pathlib import Path
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)


class SOCReportGenerator:
    """
    SCOPE - SOC Report Generator

    Generates professional PDF investigation reports
    from SCOPE analysis results.
    """

    def __init__(self, output_directory="reports"):

        self.output_directory = Path(output_directory)

        self.output_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        self.styles = getSampleStyleSheet()

        self.styles.add(
            ParagraphStyle(
                name="ReportTitle",
                parent=self.styles["Title"],
                fontSize=25,
                textColor=colors.HexColor("#12304A"),
                alignment=TA_CENTER,
                spaceAfter=12
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="SectionHeading",
                parent=self.styles["Heading2"],
                fontSize=14,
                textColor=colors.HexColor("#087E8B"),
                spaceBefore=12,
                spaceAfter=8
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="ReportBody",
                parent=self.styles["BodyText"],
                fontSize=9,
                leading=14,
                spaceAfter=6
            )
        )

    @staticmethod
    def safe(value):

        if value is None:
            return "N/A"

        return str(value)

    def create_table(self, data):

        table = Table(
            data,
            repeatRows=1,
            colWidths=None
        )

        table.setStyle(
            TableStyle([
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#12304A")
                ),
                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white
                ),
                (
                    "FONTNAME",
                    (0, 0),
                    (-1, 0),
                    "Helvetica-Bold"
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.4,
                    colors.HexColor("#C9D4DE")
                ),
                (
                    "BACKGROUND",
                    (0, 1),
                    (-1, -1),
                    colors.HexColor("#F3F7FA")
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP"
                ),
                (
                    "FONTSIZE",
                    (0, 0),
                    (-1, -1),
                    8
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                )
            ])
        )

        return table

    def add_section(self, story, title):

        story.append(
            Paragraph(
                title,
                self.styles["SectionHeading"]
            )
        )

    def add_text(self, story, text):

        story.append(
            Paragraph(
                self.safe(text),
                self.styles["ReportBody"]
            )
        )

    def generate(self, analysis, filename=None):

        if not isinstance(analysis, dict):
            raise TypeError("Analysis must be a dictionary.")

        if filename is None:

            timestamp = datetime.now().strftime(
                "%Y%m%d_%H%M%S"
            )

            filename = f"SCOPE_SOC_Report_{timestamp}.pdf"

        if Path(filename).name != filename:
            raise ValueError("Filename must not contain directory paths.")

        if not filename.lower().endswith(".pdf"):
            filename += ".pdf"

        output_path = self.output_directory / filename

        packet = analysis.get("packet_analysis", {})
        traffic = analysis.get("traffic_analysis", {})
        protocol = analysis.get("protocol_analysis", {})
        threats = analysis.get("threat_analysis", {})
        severity = analysis.get("severity_analysis", {})
        incidents = analysis.get("incident_analysis", {})
        graph = analysis.get("graph_analysis", {})
        attack_paths = analysis.get("attack_path_analysis", {})
        responses = analysis.get("response_analysis", {})

        story = []

        # Cover and report metadata.
        story.append(
            Paragraph(
                "SCOPE",
                self.styles["ReportTitle"]
            )
        )

        story.append(
            Paragraph(
                "Security Capture Observation & Processing Engine",
                self.styles["Heading2"]
            )
        )

        story.append(Spacer(1, 8 * mm))

        story.append(
            Paragraph(
                "SECURITY INVESTIGATION REPORT",
                self.styles["Heading1"]
            )
        )

        generated_at = datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")

        metadata = [
            ["Report Type", "Network Security Investigation"],
            ["Generated At", generated_at],
            ["Platform", "SCOPE"],
            ["Analysis Status", "Completed"]
        ]

        story.append(self.create_table(metadata))

        # Executive summary.
        self.add_section(story, "1. Executive Summary")

        packet_summary = packet.get("summary", {})
        threat_summary = threats.get("summary", {})
        incident_summary = incidents.get("summary", {})
        graph_summary = graph.get("summary", {})
        path_summary = attack_paths.get("summary", {})

        self.add_text(
            story,
            f"Total packets analyzed: "
            f"{packet_summary.get('total_packets', 0)}"
        )

        self.add_text(
            story,
            f"Total traffic volume: "
            f"{packet_summary.get('total_bytes', 0)} bytes"
        )

        self.add_text(
            story,
            f"Security alerts identified: "
            f"{threat_summary.get('total_alerts', 0)}"
        )

        self.add_text(
            story,
            f"Incidents correlated: "
            f"{incident_summary.get('total_incidents', 0)}"
        )

        self.add_text(
            story,
            f"Communication graph nodes: "
            f"{graph_summary.get('total_nodes', 0)}"
        )

        self.add_text(
            story,
            f"Potential communication paths: "
            f"{path_summary.get('total_paths', 0)}"
        )

        # Traffic overview.
        self.add_section(story, "2. Network Traffic Overview")

        traffic_summary = traffic.get("summary", {})

        traffic_table = [
            ["Metric", "Value"],
            [
                "Total Conversations",
                self.safe(
                    traffic_summary.get("total_conversations", 0)
                )
            ],
            [
                "Unique Communicating IPs",
                self.safe(
                    traffic_summary.get("unique_communicating_ips", 0)
                )
            ],
            [
                "Internal IPs",
                self.safe(
                    traffic_summary.get("internal_ip_count", 0)
                )
            ],
            [
                "External IPs",
                self.safe(
                    traffic_summary.get("external_ip_count", 0)
                )
            ]
        ]

        story.append(self.create_table(traffic_table))

        # Protocol overview.
        self.add_section(story, "3. Protocol Analysis")

        protocol_summary = protocol.get("summary", {})

        protocol_distribution = protocol_summary.get(
            "protocol_distribution", {}
        )

        protocol_table = [
            ["Protocol", "Packet Count"]
        ]

        for name, count in protocol_distribution.items():

            protocol_table.append([
                self.safe(name),
                self.safe(count)
            ])

        if len(protocol_table) == 1:

            protocol_table.append([
                "No data available",
                0
            ])

        story.append(self.create_table(protocol_table))

        # Threat findings.
        self.add_section(story, "4. Threat Detection Findings")

        alerts = threats.get("alerts", [])

        if alerts:

            alert_table = [
                [
                    "Rule ID",
                    "Source IP",
                    "Severity",
                    "Risk Score"
                ]
            ]

            for alert in alerts:

                alert_table.append([
                    self.safe(alert.get("rule_id")),
                    self.safe(alert.get("source_ip")),
                    self.safe(alert.get("severity")),
                    self.safe(alert.get("risk_score"))
                ])

            story.append(self.create_table(alert_table))

        else:

            self.add_text(
                story,
                "No threat alerts were supplied to the report generator."
            )

        # Severity summary.
        self.add_section(story, "5. Severity Assessment")

        severity_summary = severity.get("summary", {})

        severity_table = [
            ["Severity", "Count"],
            ["Critical", severity_summary.get("critical", 0)],
            ["High", severity_summary.get("high", 0)],
            ["Medium", severity_summary.get("medium", 0)],
            ["Low", severity_summary.get("low", 0)]
        ]

        story.append(self.create_table(severity_table))

        # Incident summary.
        self.add_section(story, "6. Incident Summary")

        incident_list = incidents.get("incidents", [])

        if incident_list:

            incident_table = [
                ["Incident ID", "Source IP", "Severity", "Status"]
            ]

            for incident in incident_list:

                incident_table.append([
                    self.safe(incident.get("incident_id")),
                    self.safe(incident.get("source_ip")),
                    self.safe(incident.get("severity")),
                    self.safe(incident.get("status"))
                ])

            story.append(self.create_table(incident_table))

        else:

            self.add_text(
                story,
                "No correlated incidents were supplied."
            )

        # Graph summary.
        self.add_section(story, "7. Network Communication Graph")

        self.add_text(
            story,
            f"Nodes: {graph_summary.get('total_nodes', 0)}"
        )

        self.add_text(
            story,
            f"Edges: {graph_summary.get('total_edges', 0)}"
        )

        self.add_text(
            story,
            f"Connected components: "
            f"{graph_summary.get('connected_components', 0)}"
        )

        # Potential paths.
        self.add_section(story, "8. Potential Communication Paths")

        paths = attack_paths.get("paths", [])

        if paths:

            path_table = [
                [
                    "Source",
                    "Destination",
                    "Hops",
                    "Severity"
                ]
            ]

            for path in paths:

                path_table.append([
                    self.safe(path.get("source_ip")),
                    self.safe(path.get("destination_ip")),
                    self.safe(path.get("hops")),
                    self.safe(path.get("severity"))
                ])

            story.append(self.create_table(path_table))

        else:

            self.add_text(
                story,
                "No potential communication paths were identified."
            )

        # Response recommendations.
        self.add_section(story, "9. Recommended Defensive Actions")

        response_list = responses.get("responses", [])

        if response_list:

            for index, response in enumerate(
                response_list,
                start=1
            ):

                self.add_text(
                    story,
                    f"Alert {index}: {response.get('title', 'Security Alert')}"
                )

                for action in response.get(
                    "recommended_actions", []
                ):

                    self.add_text(
                        story,
                        f"- {action}"
                    )

        else:

            self.add_text(
                story,
                "No response recommendations were supplied."
            )

        # Investigation limitations.
        self.add_section(story, "10. Investigation Limitations")

        self.add_text(
            story,
            "This report is based on the network records and analysis "
            "results supplied to SCOPE."
        )

        self.add_text(
            story,
            "Wireshark CSV exports may not contain complete packet "
            "payloads or all original packet fields."
        )

        self.add_text(
            story,
            "Detected alerts and potential communication paths are "
            "investigation indicators, not proof of malicious activity "
            "or successful exploitation."
        )

        self.add_text(
            story,
            "Recommended response actions require analyst validation "
            "before execution."
        )

        # Footer.
        story.append(Spacer(1, 12 * mm))

        story.append(
            Paragraph(
                "Generated by SCOPE | Security Capture Observation "
                "& Processing Engine",
                self.styles["Italic"]
            )
        )

        document = SimpleDocTemplate(
            str(output_path),
            pagesize=A4,
            rightMargin=18 * mm,
            leftMargin=18 * mm,
            topMargin=18 * mm,
            bottomMargin=18 * mm
        )

        document.build(story)

        return str(output_path)