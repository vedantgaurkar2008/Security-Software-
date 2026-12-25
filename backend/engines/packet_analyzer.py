from collections import Counter, defaultdict
from ipaddress import ip_address


class PacketAnalyzer:
    """
    SCOPE - Packet Analyzer

    Analyzes normalized packet records produced by
    the Wireshark CSV Parser.
    """

    def analyze(self, packets):
        if not isinstance(packets, list):
            raise TypeError("Packets must be provided as a list.")

        total_packets = len(packets)

        protocol_counts = Counter()
        source_counts = Counter()
        destination_counts = Counter()
        source_bytes = Counter()
        destination_bytes = Counter()
        port_counts = Counter()

        total_bytes = 0
        valid_lengths = 0
        invalid_ip_count = 0
        missing_ip_count = 0
        missing_protocol_count = 0

        valid_source_ips = set()
        valid_destination_ips = set()

        packet_lengths = []

        for packet in packets:

            if not isinstance(packet, dict):
                continue

            # Protocol analysis
            protocol = str(
                packet.get("protocol") or "UNKNOWN"
            ).strip().upper()

            if protocol:
                protocol_counts[protocol] += 1
            else:
                protocol_counts["UNKNOWN"] += 1
                missing_protocol_count += 1

            # Packet length analysis
            length = packet.get("length")

            try:
                length = int(length)

                if length < 0:
                    raise ValueError

                total_bytes += length
                valid_lengths += 1
                packet_lengths.append(length)

            except (ValueError, TypeError, OverflowError):
                length = 0

            # IP address analysis
            source = packet.get("source_ip")
            destination = packet.get("destination_ip")

            if not source or not destination:
                missing_ip_count += 1

            for ip in (source, destination):

                if not ip:
                    continue

                try:
                    ip_address(str(ip))
                except ValueError:
                    invalid_ip_count += 1

            if source:
                source = str(source).strip()
                source_counts[source] += 1
                source_bytes[source] += length

                try:
                    ip_address(source)
                    valid_source_ips.add(source)
                except ValueError:
                    pass

            if destination:
                destination = str(destination).strip()
                destination_counts[destination] += 1
                destination_bytes[destination] += length

                try:
                    ip_address(destination)
                    valid_destination_ips.add(destination)
                except ValueError:
                    pass

            # Port analysis
            for port_field in (
                "source_port",
                "destination_port"
            ):

                port = packet.get(port_field)

                if port is None:
                    continue

                try:
                    port = int(port)

                    if 0 <= port <= 65535:
                        port_counts[port] += 1

                except (ValueError, TypeError, OverflowError):
                    continue

        # Top source IP addresses
        top_sources = [
            {
                "ip": ip,
                "packets": count,
                "bytes": source_bytes[ip]
            }
            for ip, count in source_counts.most_common(10)
        ]

        # Top destination IP addresses
        top_destinations = [
            {
                "ip": ip,
                "packets": count,
                "bytes": destination_bytes[ip]
            }
            for ip, count in destination_counts.most_common(10)
        ]

        # Protocol distribution
        protocol_distribution = {
            protocol: {
                "packets": count,
                "percentage": round(
                    (count / total_packets) * 100, 2
                ) if total_packets else 0
            }
            for protocol, count in protocol_counts.items()
        }

        return {
            "summary": {
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "average_packet_size": round(
                    total_bytes / valid_lengths, 2
                ) if valid_lengths else 0,
                "minimum_packet_size": min(
                    packet_lengths
                ) if packet_lengths else 0,
                "maximum_packet_size": max(
                    packet_lengths
                ) if packet_lengths else 0,
                "unique_source_ips": len(valid_source_ips),
                "unique_destination_ips": len(valid_destination_ips),
                "unique_ips": len(
                    valid_source_ips | valid_destination_ips
                ),
                "invalid_ip_fields": invalid_ip_count,
                "missing_ip_records": missing_ip_count,
                "missing_protocol_records": missing_protocol_count
            },

            "protocol_distribution": protocol_distribution,

            "top_sources": top_sources,

            "top_destinations": top_destinations,

            "top_ports": [
                {
                    "port": port,
                    "occurrences": count
                }
                for port, count in port_counts.most_common(10)
            ]
        }