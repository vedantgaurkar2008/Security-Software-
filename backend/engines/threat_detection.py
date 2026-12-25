from collections import defaultdict
from ipaddress import ip_address


class ThreatDetectionEngine:
    """
    SCOPE - Threat Detection Engine

    Identifies suspicious network patterns from
    normalized Wireshark CSV packet records.

    Findings are heuristic indicators, not confirmed attacks.
    """

    SUSPICIOUS_PORTS = {
        23: "Telnet",
        135: "MS-RPC",
        139: "NetBIOS",
        445: "SMB",
        1433: "Microsoft SQL Server",
        3306: "MySQL",
        3389: "RDP",
        4444: "Common Metasploit default port",
        5900: "VNC"
    }

    def __init__(
        self,
        port_scan_threshold=10,
        syn_threshold=100,
        icmp_threshold=100,
        traffic_threshold=1000000
    ):

        self.port_scan_threshold = port_scan_threshold
        self.syn_threshold = syn_threshold
        self.icmp_threshold = icmp_threshold
        self.traffic_threshold = traffic_threshold

    @staticmethod
    def is_private_ip(value):

        try:
            return ip_address(str(value)).is_private
        except ValueError:
            return False

    @staticmethod
    def extract_flags(info):

        info = str(info or "").upper()

        if "[" not in info or "]" not in info:
            return set()

        flags_text = info.split("[", 1)[1].split("]", 1)[0]

        return {
            flag.strip()
            for flag in flags_text.split(",")
            if flag.strip()
        }

    @staticmethod
    def extract_ports(packet):

        ports = set()

        for field in ("source_port", "destination_port"):

            try:
                port = int(packet.get(field))

                if 0 <= port <= 65535:
                    ports.add(port)

            except (ValueError, TypeError, OverflowError):
                continue

        return ports

    @staticmethod
    def create_alert(
        rule_id,
        title,
        description,
        source_ip,
        severity,
        evidence
    ):

        return {
            "rule_id": rule_id,
            "title": title,
            "description": description,
            "source_ip": source_ip,
            "severity": severity,
            "evidence": evidence,
            "category": "NETWORK"
        }

    def analyze(self, packets):

        if not isinstance(packets, list):
            raise TypeError("Packets must be provided as a list.")

        alerts = []

        source_ports = defaultdict(set)
        source_syn_counts = defaultdict(int)
        source_icmp_counts = defaultdict(int)
        source_bytes = defaultdict(int)

        suspicious_port_hits = defaultdict(list)

        # ---------------------------------
        # 1. Collect network statistics
        # ---------------------------------

        for packet in packets:

            if not isinstance(packet, dict):
                continue

            source = packet.get("source_ip")
            destination = packet.get("destination_ip")

            if not source or not destination:
                continue

            protocol = str(
                packet.get("protocol") or "UNKNOWN"
            ).upper()

            info = str(packet.get("info") or "")

            ports = self.extract_ports(packet)

            try:
                length = max(
                    0,
                    int(packet.get("length") or 0)
                )
            except (ValueError, TypeError, OverflowError):
                length = 0

            source_bytes[source] += length

            # Port scanning indicators
            if protocol in ("TCP", "UDP"):

                source_ports[source].update(ports)

            # TCP SYN indicators
            if protocol == "TCP":

                flags = self.extract_flags(info)

                if "SYN" in flags:
                    source_syn_counts[source] += 1

            # ICMP activity
            if protocol in ("ICMP", "ICMPV6"):

                source_icmp_counts[source] += 1

            # Suspicious destination ports
            for port in ports:

                if port in self.SUSPICIOUS_PORTS:

                    suspicious_port_hits[source].append({
                        "destination_ip": destination,
                        "port": port,
                        "service": self.SUSPICIOUS_PORTS[port]
                    })

        # ---------------------------------
        # 2. Port scanning detection
        # ---------------------------------

        for source, ports in source_ports.items():

            if len(ports) >= self.port_scan_threshold:

                alerts.append(
                    self.create_alert(
                        rule_id="SCOPE-THREAT-001",
                        title="Possible Port Scanning",
                        description=(
                            "A source contacted an unusually large "
                            "number of distinct ports."
                        ),
                        source_ip=source,
                        severity="HIGH",
                        evidence={
                            "unique_ports": len(ports),
                            "threshold": self.port_scan_threshold
                        }
                    )
                )

        # ---------------------------------
        # 3. SYN activity detection
        # ---------------------------------

        for source, count in source_syn_counts.items():

            if count >= self.syn_threshold:

                alerts.append(
                    self.create_alert(
                        rule_id="SCOPE-THREAT-002",
                        title="High TCP SYN Activity",
                        description=(
                            "A source generated a high number of "
                            "TCP SYN packets."
                        ),
                        source_ip=source,
                        severity="HIGH",
                        evidence={
                            "syn_packets": count,
                            "threshold": self.syn_threshold
                        }
                    )
                )

        # ---------------------------------
        # 4. ICMP activity detection
        # ---------------------------------

        for source, count in source_icmp_counts.items():

            if count >= self.icmp_threshold:

                alerts.append(
                    self.create_alert(
                        rule_id="SCOPE-THREAT-003",
                        title="High ICMP Activity",
                        description=(
                            "A source generated a high volume "
                            "of ICMP packets."
                        ),
                        source_ip=source,
                        severity="MEDIUM",
                        evidence={
                            "icmp_packets": count,
                            "threshold": self.icmp_threshold
                        }
                    )
                )

        # ---------------------------------
        # 5. Suspicious service detection
        # ---------------------------------

        for source, hits in suspicious_port_hits.items():

            alerts.append(
                self.create_alert(
                    rule_id="SCOPE-THREAT-004",
                    title="Sensitive Service Communication",
                    description=(
                        "Traffic involved a port commonly "
                        "associated with sensitive services."
                    ),
                    source_ip=source,
                    severity="MEDIUM",
                    evidence={
                        "connections": hits
                    }
                )
            )

        # ---------------------------------
        # 6. Unusual traffic volume
        # ---------------------------------

        for source, byte_count in source_bytes.items():

            if byte_count >= self.traffic_threshold:

                alerts.append(
                    self.create_alert(
                        rule_id="SCOPE-THREAT-005",
                        title="High Source Traffic Volume",
                        description=(
                            "A source generated unusually high "
                            "recorded traffic volume."
                        ),
                        source_ip=source,
                        severity="MEDIUM",
                        evidence={
                            "bytes": byte_count,
                            "threshold": self.traffic_threshold
                        }
                    )
                )

        # ---------------------------------
        # 7. External communication
        # ---------------------------------

        external_communications = []

        for packet in packets:

            if not isinstance(packet, dict):
                continue

            source = packet.get("source_ip")
            destination = packet.get("destination_ip")

            if not source or not destination:
                continue

            source_private = self.is_private_ip(source)
            destination_private = self.is_private_ip(destination)

            if source_private != destination_private:

                external_communications.append({
                    "source_ip": source,
                    "destination_ip": destination,
                    "protocol": packet.get("protocol")
                })

        # ---------------------------------
        # 8. Final results
        # ---------------------------------

        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        for alert in alerts:

            severity = alert["severity"]

            if severity in severity_counts:
                severity_counts[severity] += 1

        return {

            "summary": {
                "total_alerts": len(alerts),
                "critical_alerts": severity_counts["CRITICAL"],
                "high_alerts": severity_counts["HIGH"],
                "medium_alerts": severity_counts["MEDIUM"],
                "low_alerts": severity_counts["LOW"],
                "external_communications": len(
                    external_communications
                )
            },

            "alerts": alerts,

            "external_communications": external_communications
        }