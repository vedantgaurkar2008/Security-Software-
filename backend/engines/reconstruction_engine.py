from collections import defaultdict
from datetime import datetime


class ReconstructionEngine:
    """
    SCOPE - Reconstruction Engine

    Groups normalized Wireshark packet records into
    bidirectional conversations and chronological timelines.

    This module reconstructs metadata from CSV records.
    It does not recover unavailable packet payloads.
    """

    @staticmethod
    def normalize_endpoint(ip, port):
        ip = str(ip or "UNKNOWN").strip()

        try:
            port = int(port)
        except (ValueError, TypeError, OverflowError):
            port = None

        return ip, port

    @staticmethod
    def parse_timestamp(timestamp):
        """
        Parse common timestamp formats.

        Returns None when the timestamp cannot be parsed.
        """

        if not timestamp:
            return None

        timestamp = str(timestamp).strip()

        formats = [
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S%z",
            "%H:%M:%S.%f",
            "%H:%M:%S",
        ]

        for fmt in formats:
            try:
                return datetime.strptime(timestamp, fmt)
            except ValueError:
                continue

        return None

    @staticmethod
    def get_conversation_key(packet):
        """
        Generate a direction-independent conversation key.
        """

        source = ReconstructionEngine.normalize_endpoint(
            packet.get("source_ip"),
            packet.get("source_port")
        )

        destination = ReconstructionEngine.normalize_endpoint(
            packet.get("destination_ip"),
            packet.get("destination_port")
        )

        protocol = str(
            packet.get("protocol") or "UNKNOWN"
        ).strip().upper()

        endpoints = sorted([source, destination])

        return (
            protocol,
            endpoints[0],
            endpoints[1]
        )

    def reconstruct(self, packets):

        if not isinstance(packets, list):
            raise TypeError("Packets must be provided as a list.")

        conversations = defaultdict(list)
        invalid_packets = 0

        # ---------------------------------
        # 1. Group packets into conversations
        # ---------------------------------

        for packet in packets:

            if not isinstance(packet, dict):
                invalid_packets += 1
                continue

            source_ip = packet.get("source_ip")
            destination_ip = packet.get("destination_ip")

            if not source_ip or not destination_ip:
                invalid_packets += 1
                continue

            key = self.get_conversation_key(packet)

            conversations[key].append(packet)

        reconstructed = []

        # ---------------------------------
        # 2. Build conversation records
        # ---------------------------------

        for index, (key, flow_packets) in enumerate(
            conversations.items(),
            start=1
        ):

            protocol, endpoint_a, endpoint_b = key

            ordered_packets = sorted(
                flow_packets,
                key=lambda packet: (
                    self.parse_timestamp(
                        packet.get("timestamp")
                    ) is None,
                    self.parse_timestamp(
                        packet.get("timestamp")
                    ) or datetime.max
                )
            )

            a_to_b = 0
            b_to_a = 0

            total_bytes = 0
            timeline = []

            for packet in ordered_packets:

                source = self.normalize_endpoint(
                    packet.get("source_ip"),
                    packet.get("source_port")
                )

                destination = self.normalize_endpoint(
                    packet.get("destination_ip"),
                    packet.get("destination_port")
                )

                if source == endpoint_a and destination == endpoint_b:
                    a_to_b += 1
                    direction = "A_TO_B"

                elif source == endpoint_b and destination == endpoint_a:
                    b_to_a += 1
                    direction = "B_TO_A"

                else:
                    direction = "UNKNOWN"

                try:
                    packet_length = int(
                        packet.get("length") or 0
                    )
                    packet_length = max(packet_length, 0)

                except (ValueError, TypeError, OverflowError):
                    packet_length = 0

                total_bytes += packet_length

                timeline.append({
                    "packet_number": packet.get("packet_number"),
                    "timestamp": packet.get("timestamp"),
                    "source_ip": packet.get("source_ip"),
                    "destination_ip": packet.get("destination_ip"),
                    "source_port": packet.get("source_port"),
                    "destination_port": packet.get("destination_port"),
                    "direction": direction,
                    "length": packet_length,
                    "info": packet.get("info", "")
                })

            reconstructed.append({

                "conversation_id": f"CONV-{index:04d}",

                "protocol": protocol,

                "endpoint_a": {
                    "ip": endpoint_a[0],
                    "port": endpoint_a[1]
                },

                "endpoint_b": {
                    "ip": endpoint_b[0],
                    "port": endpoint_b[1]
                },

                "total_packets": len(ordered_packets),

                "total_bytes": total_bytes,

                "a_to_b_packets": a_to_b,

                "b_to_a_packets": b_to_a,

                "bidirectional": (
                    a_to_b > 0 and b_to_a > 0
                ),

                "first_seen": (
                    ordered_packets[0].get("timestamp")
                    if ordered_packets else None
                ),

                "last_seen": (
                    ordered_packets[-1].get("timestamp")
                    if ordered_packets else None
                ),

                "timeline": timeline
            })

        # ---------------------------------
        # 3. Sort conversations by volume
        # ---------------------------------

        reconstructed.sort(
            key=lambda conversation: conversation["total_bytes"],
            reverse=True
        )

        # ---------------------------------
        # 4. Return reconstruction results
        # ---------------------------------

        return {

            "summary": {
                "total_packets": sum(
                    item["total_packets"]
                    for item in reconstructed
                ),

                "total_conversations": len(reconstructed),

                "bidirectional_conversations": sum(
                    item["bidirectional"]
                    for item in reconstructed
                ),

                "invalid_packets": invalid_packets,

                "total_bytes": sum(
                    item["total_bytes"]
                    for item in reconstructed
                )
            },

            "conversations": reconstructed
        }