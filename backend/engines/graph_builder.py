import ipaddress
import networkx as nx
from collections import Counter


class GraphBuilder:
    """
    SCOPE - Graph Builder

    Converts normalized network packet records into
    an undirected communication relationship graph.

    Nodes represent IP addresses.
    Edges represent communication between IP addresses.
    """

    @staticmethod
    def classify_ip(ip):
        """Classify an IP address."""

        try:
            address = ipaddress.ip_address(str(ip))

            if address.is_private:
                return "PRIVATE"

            if address.is_global:
                return "PUBLIC"

            return "NON_GLOBAL"

        except (ValueError, TypeError):
            return "INVALID"

    def build(self, packets):
        """Build a network communication graph from packets."""

        if not isinstance(packets, list):
            raise TypeError("Packets must be provided as a list.")

        graph = nx.Graph()

        invalid_packets = 0
        total_bytes = 0
        protocol_counts = Counter()

        for packet in packets:

            if not isinstance(packet, dict):
                invalid_packets += 1
                continue

            source = packet.get("source_ip")
            destination = packet.get("destination_ip")

            if not source or not destination:
                invalid_packets += 1
                continue

            source = str(source).strip()
            destination = str(destination).strip()

            if not source or not destination:
                invalid_packets += 1
                continue

            protocol = str(
                packet.get("protocol") or "UNKNOWN"
            ).strip().upper()

            try:
                packet_size = max(
                    0,
                    int(packet.get("length") or 0)
                )
            except (ValueError, TypeError, OverflowError):
                packet_size = 0

            total_bytes += packet_size
            protocol_counts[protocol] += 1

            # Create source node if it does not exist.
            if not graph.has_node(source):

                graph.add_node(
                    source,
                    ip=source,
                    classification=self.classify_ip(source),
                    sent_packets=0,
                    received_packets=0,
                    sent_bytes=0,
                    received_bytes=0
                )

            # Create destination node if it does not exist.
            if not graph.has_node(destination):

                graph.add_node(
                    destination,
                    ip=destination,
                    classification=self.classify_ip(destination),
                    sent_packets=0,
                    received_packets=0,
                    sent_bytes=0,
                    received_bytes=0
                )

            # Update source statistics.
            graph.nodes[source]["sent_packets"] += 1
            graph.nodes[source]["sent_bytes"] += packet_size

            # Update destination statistics.
            graph.nodes[destination]["received_packets"] += 1
            graph.nodes[destination]["received_bytes"] += packet_size

            # Update communication edge.
            if graph.has_edge(source, destination):

                edge = graph[source][destination]

                edge["packets"] += 1
                edge["bytes"] += packet_size

                edge["protocols"][protocol] = (
                    edge["protocols"].get(protocol, 0) + 1
                )

            else:

                graph.add_edge(
                    source,
                    destination,
                    packets=1,
                    bytes=packet_size,
                    protocols={
                        protocol: 1
                    }
                )

        # Build node information.
        nodes = []

        for ip, attributes in graph.nodes(data=True):

            nodes.append({
                "ip": ip,
                "classification": attributes["classification"],
                "degree": graph.degree(ip),
                "sent_packets": attributes["sent_packets"],
                "received_packets": attributes["received_packets"],
                "sent_bytes": attributes["sent_bytes"],
                "received_bytes": attributes["received_bytes"]
            })

        # Build edge information.
        edges = []

        for source, destination, attributes in graph.edges(data=True):

            edges.append({
                "source": source,
                "destination": destination,
                "packets": attributes["packets"],
                "bytes": attributes["bytes"],
                "protocols": attributes["protocols"]
            })

        # Identify connected network components.
        connected_components = list(
            nx.connected_components(graph)
        )

        # Count private and public IP nodes.
        private_nodes = sum(
            1 for _, data in graph.nodes(data=True)
            if data["classification"] == "PRIVATE"
        )

        public_nodes = sum(
            1 for _, data in graph.nodes(data=True)
            if data["classification"] == "PUBLIC"
        )

        return {
            "summary": {
                "total_packets": sum(
                    edge["packets"]
                    for edge in edges
                ),

                "total_bytes": total_bytes,

                "total_nodes": graph.number_of_nodes(),

                "total_edges": graph.number_of_edges(),

                "private_nodes": private_nodes,

                "public_nodes": public_nodes,

                "connected_components": len(
                    connected_components
                ),

                "invalid_packets": invalid_packets,

                "protocol_distribution": dict(
                    protocol_counts
                )
            },

            "nodes": nodes,

            "edges": edges,

            "components": [
                sorted(component)
                for component in connected_components
            ]
        }