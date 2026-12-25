import networkx as nx


class AttackPathEngine:
    """
    SCOPE - Attack Path Engine

    Identifies possible communication paths between
    alert-associated IP addresses and reachable public IPs.

    These paths represent network connectivity,
    not confirmed exploitation or compromise.
    """

    def __init__(self, max_paths_per_source=5):

        self.max_paths_per_source = max_paths_per_source

    def build_graph(self, graph_data):

        if not isinstance(graph_data, dict):
            raise TypeError("Graph data must be a dictionary.")

        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])

        if not isinstance(nodes, list):
            raise ValueError("Graph nodes must be a list.")

        if not isinstance(edges, list):
            raise ValueError("Graph edges must be a list.")

        graph = nx.Graph()

        # Add network nodes.
        for node in nodes:

            if not isinstance(node, dict):
                continue

            ip = node.get("ip")

            if not ip:
                continue

            graph.add_node(
                str(ip),
                classification=node.get(
                    "classification", "UNKNOWN"
                )
            )

        # Add communication edges.
        for edge in edges:

            if not isinstance(edge, dict):
                continue

            source = edge.get("source")
            destination = edge.get("destination")

            if not source or not destination:
                continue

            source = str(source)
            destination = str(destination)

            if source not in graph:
                graph.add_node(
                    source,
                    classification="UNKNOWN"
                )

            if destination not in graph:
                graph.add_node(
                    destination,
                    classification="UNKNOWN"
                )

            try:
                packets = max(
                    0,
                    int(edge.get("packets", 0))
                )
            except (ValueError, TypeError):
                packets = 0

            try:
                byte_count = max(
                    0,
                    int(edge.get("bytes", 0))
                )
            except (ValueError, TypeError):
                byte_count = 0

            protocols = edge.get("protocols", {})

            if not isinstance(protocols, dict):
                protocols = {}

            if graph.has_edge(source, destination):

                graph[source][destination]["packets"] += packets

                graph[source][destination]["bytes"] += byte_count

                for protocol, count in protocols.items():

                    try:
                        count = max(0, int(count))
                    except (ValueError, TypeError):
                        count = 0

                    existing = graph[source][destination][
                        "protocols"
                    ]

                    existing[protocol] = (
                        existing.get(protocol, 0) + count
                    )

            else:

                graph.add_edge(
                    source,
                    destination,
                    packets=packets,
                    bytes=byte_count,
                    protocols=protocols.copy()
                )

        return graph

    @staticmethod
    def extract_alert_sources(alerts):

        sources = {}

        if not isinstance(alerts, list):
            return sources

        for alert in alerts:

            if not isinstance(alert, dict):
                continue

            source_ip = alert.get("source_ip")

            if not source_ip:
                continue

            source_ip = str(source_ip).strip()

            if not source_ip:
                continue

            if source_ip not in sources:

                sources[source_ip] = {
                    "severity": alert.get(
                        "severity", "UNKNOWN"
                    ),
                    "risk_score": alert.get(
                        "risk_score", 0
                    ),
                    "alert_count": 0,
                    "rules": []
                }

            sources[source_ip]["alert_count"] += 1

            rule = alert.get("rule_id")

            if rule and rule not in sources[source_ip]["rules"]:

                sources[source_ip]["rules"].append(rule)

            # Keep the highest severity alert.
            severity_order = {
                "CRITICAL": 4,
                "HIGH": 3,
                "MEDIUM": 2,
                "LOW": 1,
                "UNKNOWN": 0
            }

            current = sources[source_ip]["severity"]

            incoming = alert.get("severity", "UNKNOWN")

            if severity_order.get(
                str(incoming).upper(), 0
            ) > severity_order.get(
                str(current).upper(), 0
            ):

                sources[source_ip]["severity"] = incoming

            try:
                risk = float(alert.get("risk_score", 0) or 0)
            except (ValueError, TypeError):
                risk = 0

            sources[source_ip]["risk_score"] = max(
                sources[source_ip]["risk_score"],
                risk
            )

        return sources

    def analyze(self, graph_data, alerts=None):

        graph = self.build_graph(graph_data)

        alert_sources = self.extract_alert_sources(
            alerts or []
        )

        paths = []

        for source_ip, alert_info in alert_sources.items():

            # The alert source must exist in the network graph.
            if source_ip not in graph:
                continue

            # Find public IP destinations.
            public_destinations = [
                ip
                for ip, attributes in graph.nodes(data=True)
                if attributes.get("classification") == "PUBLIC"
                and ip != source_ip
            ]

            found_paths = 0

            for destination_ip in sorted(public_destinations):

                if found_paths >= self.max_paths_per_source:
                    break

                try:

                    path = nx.shortest_path(
                        graph,
                        source=source_ip,
                        target=destination_ip
                    )

                except nx.NetworkXNoPath:
                    continue

                except nx.NodeNotFound:
                    continue

                total_packets = 0
                total_bytes = 0
                protocols = {}

                # Collect evidence from every edge in the path.
                for index in range(len(path) - 1):

                    source = path[index]
                    destination = path[index + 1]

                    edge = graph[source][destination]

                    total_packets += edge.get("packets", 0)

                    total_bytes += edge.get("bytes", 0)

                    for protocol, count in edge.get(
                        "protocols", {}
                    ).items():

                        protocols[protocol] = (
                            protocols.get(protocol, 0) + count
                        )

                paths.append({

                    "source_ip": source_ip,

                    "destination_ip": destination_ip,

                    "path": path,

                    "hops": len(path) - 1,

                    "severity": alert_info["severity"],

                    "risk_score": alert_info["risk_score"],

                    "alert_count": alert_info["alert_count"],

                    "rules": alert_info["rules"],

                    "total_packets": total_packets,

                    "total_bytes": total_bytes,

                    "protocols": protocols,

                    "classification": "POTENTIAL_COMMUNICATION_PATH"

                })

                found_paths += 1

        # Rank paths by severity, risk, and hop count.
        severity_order = {
            "CRITICAL": 4,
            "HIGH": 3,
            "MEDIUM": 2,
            "LOW": 1,
            "UNKNOWN": 0
        }

        paths.sort(
            key=lambda item: (
                severity_order.get(
                    str(item["severity"]).upper(), 0
                ),
                item["risk_score"],
                -item["hops"]
            ),
            reverse=True
        )

        severity_summary = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "UNKNOWN": 0
        }

        for path in paths:

            severity = str(
                path["severity"]
            ).upper()

            if severity not in severity_summary:
                severity = "UNKNOWN"

            severity_summary[severity] += 1

        return {

            "summary": {

                "total_paths": len(paths),

                "unique_alert_sources": len(alert_sources),

                "public_destinations": sum(
                    1
                    for _, data in graph.nodes(data=True)
                    if data.get("classification") == "PUBLIC"
                ),

                "critical_paths": severity_summary["CRITICAL"],

                "high_paths": severity_summary["HIGH"],

                "medium_paths": severity_summary["MEDIUM"],

                "low_paths": severity_summary["LOW"],

                "unknown_severity_paths": severity_summary["UNKNOWN"]

            },

            "paths": paths,

            "severity_distribution": severity_summary

        }