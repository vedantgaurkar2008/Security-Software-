import ipaddress
from collections import defaultdict


class TrafficAnalyzer:
    """
    SCOPE - Traffic Analyzer

    Analyzes communication patterns between network devices.

    Features:
    - Communication relationship identification
    - Bidirectional conversation grouping
    - Traffic volume analysis
    - Internal/external IP classification
    - Top network conversations
    """

    @staticmethod
    def classify_ip(value):
        """Classify an IP address as private, public or unknown."""

        if not value:
            return "UNKNOWN"

        try:
            address = ipaddress.ip_address(str(value).strip())

            if address.is_private:
                return "PRIVATE"

            if address.is_global:
                return "PUBLIC"

            return "NON_GLOBAL"

        except ValueError:
            return "INVALID"

    @staticmethod
    def endpoint(ip, port):
        """Create a consistent endpoint representation."""

        return (
            str(ip).strip() if ip else "UNKNOWN",
            port
        )

    @staticmethod
    def normalize_port(value):
        """Validate a port number."""

        if value is None:
            return None

        try:
            port = int(value)

            if 0 <= port <= 65535:
                return port

        except (ValueError, TypeError, OverflowError):
            pass

        return None

    def analyze(self, packets):

        if not isinstance(packets, list):
            raise TypeError("Packets must be provided as a list.")

        conversations = {}

        source_traffic = defaultdict(
            lambda: {"packets": 0, "bytes": 0}
        )

        destination_traffic = defaultdict(
            lambda: {"packets": 0, "bytes": 0}
        )

        ip_classification = {}

        missing_endpoint_records = 0
        invalid_records = 0

        for packet in packets:

            if not isinstance(packet, dict):
                invalid_records += 1
                continue

            source_ip = packet.get("source_ip")
            destination_ip = packet.get("destination_ip")

            if not source_ip or not destination_ip:
                missing_endpoint_records += 1
                continue

            source_ip = str(source_ip).strip()
            destination_ip = str(destination_ip).strip()

            if not source_ip or not destination_ip:
                missing_endpoint_records += 1
                continue

            protocol = str(
                packet.get("protocol") or "UNKNOWN"
            ).strip().upper()

            source_port = self.normalize_port(
                packet.get("source_port")
            )

            destination_port = self.normalize_port(
                packet.get("destination_port")
            )

            try:
                packet_size = int(packet.get("length") or 0)

                if packet_size < 0:
                    packet_size = 0

            except (ValueError, TypeError, OverflowError):
                packet_size = 0

            source_endpoint = self.endpoint(
                source_ip,
                source_port
            )

            destination_endpoint = self.endpoint(
                destination_ip,
                destination_port
            )

            # Treat both communication directions as one conversation.
            endpoints = tuple(
                sorted([
                    source_endpoint,
                    destination_endpoint
                ])
            )

            conversation_key = (
                protocol,
                endpoints
            )

            if conversation_key not in conversations:

                conversations[conversation_key] = {
                    "protocol": protocol,
                    "endpoint_a": endpoints[0],
                    "endpoint_b": endpoints[1],
                    "total_packets": 0,
                    "total_bytes": 0,
                    "a_to_b_packets": 0,
                    "b_to_a_packets": 0,
                    "a_to_b_bytes": 0,
                    "b_to_a_bytes": 0
                }

            conversation = conversations[conversation_key]

            conversation["total_packets"] += 1
            conversation["total_bytes"] += packet_size

            if (
                source_endpoint == endpoints[0]
                and destination_endpoint == endpoints[1]
            ):
                conversation["a_to_b_packets"] += 1
                conversation["a_to_b_bytes"] += packet_size

            else:
                conversation["b_to_a_packets"] += 1
                conversation["b_to_a_bytes"] += packet_size

            # Source traffic statistics
            source_traffic[source_ip]["packets"] += 1
            source_traffic[source_ip]["bytes"] += packet_size

            # Destination traffic statistics
            destination_traffic[destination_ip]["packets"] += 1
            destination_traffic[destination_ip]["bytes"] += packet_size

            # IP classification
            ip_classification[source_ip] = self.classify_ip(source_ip)
            ip_classification[destination_ip] = self.classify_ip(
                destination_ip
            )

        conversation_list = list(conversations.values())

        conversation_list.sort(
            key=lambda item: item["total_bytes"],
            reverse=True
        )

        top_conversations = conversation_list[:10]

        total_conversation_bytes = sum(
            item["total_bytes"]
            for item in conversation_list
        )

        internal_ips = [
            ip for ip, category in ip_classification.items()
            if category == "PRIVATE"
        ]

        external_ips = [
            ip for ip, category in ip_classification.items()
            if category == "PUBLIC"
        ]

        return {
            "summary": {
                "total_conversations": len(conversation_list),
                "total_conversation_packets": sum(
                    item["total_packets"]
                    for item in conversation_list
                ),
                "total_conversation_bytes": total_conversation_bytes,
                "unique_communicating_ips": len(ip_classification),
                "internal_ip_count": len(internal_ips),
                "external_ip_count": len(external_ips),
                "missing_endpoint_records": missing_endpoint_records,
                "invalid_records": invalid_records
            },

            "top_conversations": top_conversations,

            "source_traffic": [
                {
                    "ip": ip,
                    **stats
                }
                for ip, stats in sorted(
                    source_traffic.items(),
                    key=lambda item: item[1]["bytes"],
                    reverse=True
                )[:10]
            ],

            "destination_traffic": [
                {
                    "ip": ip,
                    **stats
                }
                for ip, stats in sorted(
                    destination_traffic.items(),
                    key=lambda item: item[1]["bytes"],
                    reverse=True
                )[:10]
            ],

            "ip_classification": ip_classification,

            "internal_ips": internal_ips,

            "external_ips": external_ips
        }