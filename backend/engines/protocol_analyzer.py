import re
from collections import Counter


class ProtocolAnalyzer:
    """
    SCOPE - Protocol Analyzer

    Extracts protocol-level intelligence from normalized
    Wireshark CSV packet records.
    """

    SERVICE_PORTS = {
        20: "FTP-DATA",
        21: "FTP",
        22: "SSH",
        23: "TELNET",
        25: "SMTP",
        53: "DNS",
        67: "DHCP",
        68: "DHCP",
        80: "HTTP",
        110: "POP3",
        123: "NTP",
        143: "IMAP",
        161: "SNMP",
        389: "LDAP",
        443: "HTTPS",
        445: "SMB",
        465: "SMTPS",
        587: "SMTP",
        993: "IMAPS",
        995: "POP3S",
        3306: "MYSQL",
        3389: "RDP",
        5432: "POSTGRESQL",
        8080: "HTTP-ALT",
        8443: "HTTPS-ALT"
    }

    TCP_FLAGS = [
        "SYN", "ACK", "FIN", "RST",
        "PSH", "URG", "ECE", "CWR"
    ]

    HTTP_METHODS = [
        "GET", "POST", "PUT", "DELETE",
        "PATCH", "HEAD", "OPTIONS", "CONNECT"
    ]

    @staticmethod
    def extract_ports(packet, info):
        """
        Extract ports from dedicated CSV columns.
        If unavailable, inspect the Wireshark Info field.
        """

        detected_ports = set()

        for field in ("source_port", "destination_port"):

            port = packet.get(field)

            try:
                port = int(port)

                if 0 <= port <= 65535:
                    detected_ports.add(port)

            except (ValueError, TypeError, OverflowError):
                continue

        # Inspect Info only when dedicated ports are absent.
        if not detected_ports:

            matches = re.search(
                r"\b(\d{1,5})\s*(?:→|->)\s*(\d{1,5})\b",
                info
            )

            if matches:

                for value in matches.groups():

                    port = int(value)

                    if 0 <= port <= 65535:
                        detected_ports.add(port)

        return detected_ports

    def analyze(self, packets):

        if not isinstance(packets, list):
            raise TypeError("Packets must be provided as a list.")

        protocol_counts = Counter()
        transport_counts = Counter()
        service_counts = Counter()
        tcp_flag_counts = Counter()
        http_method_counts = Counter()

        dns_records = []
        tls_events = []

        unknown_packets = 0
        total_packets = 0

        for packet in packets:

            if not isinstance(packet, dict):
                continue

            total_packets += 1

            protocol = str(
                packet.get("protocol") or "UNKNOWN"
            ).strip().upper()

            info = str(
                packet.get("info") or ""
            ).strip()

            protocol_counts[protocol] += 1

            # ---------------------------------
            # 1. Protocol classification
            # ---------------------------------

            if protocol in ("TCP", "UDP", "ICMP", "ICMPV6"):
                transport_counts[protocol] += 1

            elif protocol == "UNKNOWN":
                unknown_packets += 1

            # ---------------------------------
            # 2. Service identification
            # ---------------------------------

            detected_ports = self.extract_ports(
                packet,
                info
            )

            for port in detected_ports:

                service = self.SERVICE_PORTS.get(port)

                if service:
                    service_counts[service] += 1

            # ---------------------------------
            # 3. TCP flag extraction
            # ---------------------------------

            if protocol == "TCP":

                match = re.search(
                    r"\[([A-Z,\s]+)\]",
                    info.upper()
                )

                if match:

                    flags = match.group(1)

                    for flag in self.TCP_FLAGS:

                        if re.search(
                            rf"\b{flag}\b",
                            flags
                        ):
                            tcp_flag_counts[flag] += 1

            # ---------------------------------
            # 4. HTTP method extraction
            # ---------------------------------

            if protocol in ("HTTP", "HTTP2"):

                for method in self.HTTP_METHODS:

                    if re.search(
                        rf"\b{method}\s+\S+",
                        info.upper()
                    ):
                        http_method_counts[method] += 1
                        break

            # ---------------------------------
            # 5. DNS analysis
            # ---------------------------------

            if protocol == "DNS":

                dns_records.append({
                    "packet_number": packet.get("packet_number"),
                    "source_ip": packet.get("source_ip"),
                    "destination_ip": packet.get("destination_ip"),
                    "info": info
                })

            # ---------------------------------
            # 6. TLS analysis
            # ---------------------------------

            if protocol in ("TLS", "SSL"):

                upper_info = info.upper()

                tls_event = {
                    "packet_number": packet.get("packet_number"),
                    "source_ip": packet.get("source_ip"),
                    "destination_ip": packet.get("destination_ip"),
                    "info": info,
                    "event_type": "OTHER"
                }

                if "CLIENT HELLO" in upper_info:
                    tls_event["event_type"] = "CLIENT_HELLO"

                elif "SERVER HELLO" in upper_info:
                    tls_event["event_type"] = "SERVER_HELLO"

                elif "CERTIFICATE" in upper_info:
                    tls_event["event_type"] = "CERTIFICATE"

                elif "APPLICATION DATA" in upper_info:
                    tls_event["event_type"] = "APPLICATION_DATA"

                tls_events.append(tls_event)

        # ---------------------------------
        # 7. Protocol distribution
        # ---------------------------------

        protocol_distribution = {
            protocol: {
                "packets": count,
                "percentage": round(
                    count / total_packets * 100, 2
                ) if total_packets else 0
            }
            for protocol, count in protocol_counts.items()
        }

        # ---------------------------------
        # 8. Final analysis result
        # ---------------------------------

        return {

            "summary": {
                "total_packets": total_packets,
                "unique_protocols": len(protocol_counts),
                "unknown_packets": unknown_packets,

                "dns_packets": protocol_counts.get("DNS", 0),

                "tcp_packets": protocol_counts.get("TCP", 0),

                "udp_packets": protocol_counts.get("UDP", 0),

                "tls_packets": (
                    protocol_counts.get("TLS", 0)
                    + protocol_counts.get("SSL", 0)
                ),

                "http_packets": (
                    protocol_counts.get("HTTP", 0)
                    + protocol_counts.get("HTTP2", 0)
                )
            },

            "protocol_distribution": protocol_distribution,

            "transport_distribution": dict(transport_counts),

            "service_distribution": dict(service_counts),

            "tcp_flags": dict(tcp_flag_counts),

            "http_methods": dict(http_method_counts),

            "dns_records": dns_records,

            "tls_events": tls_events
        }