from collections import defaultdict


class IncidentEngine:
    """
    SCOPE - Incident Engine

    Groups related security alerts into incidents.

    Initial correlation strategy:
    - Source IP
    - Alert category

    This is heuristic correlation, not confirmed attribution.
    """

    SEVERITY_RANK = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4
    }

    def __init__(self):
        self.incident_counter = 0

    @staticmethod
    def normalize_source(alert):

        source = alert.get("source_ip")

        if source:
            return str(source).strip()

        return "UNKNOWN"

    @staticmethod
    def normalize_category(alert):

        category = alert.get("category")

        if category:
            return str(category).strip().upper()

        return "UNCATEGORIZED"

    def get_correlation_key(self, alert, index):

        source = self.normalize_source(alert)
        category = self.normalize_category(alert)

        # Unknown sources are kept separate because
        # they cannot be reliably correlated.
        if source == "UNKNOWN":
            return ("UNKNOWN", category, index)

        return (source, category)

    def get_highest_severity(self, alerts):

        return max(
            (
                str(alert.get("severity", "LOW")).upper()
                for alert in alerts
            ),
            key=lambda severity: self.SEVERITY_RANK.get(
                severity, 1
            )
        )

    @staticmethod
    def get_priority(severity):

        priorities = {
            "CRITICAL": "IMMEDIATE",
            "HIGH": "HIGH",
            "MEDIUM": "MODERATE",
            "LOW": "INFORMATIONAL"
        }

        return priorities.get(
            severity,
            "INFORMATIONAL"
        )

    def create_incident(self, alerts):

        self.incident_counter += 1

        highest_severity = self.get_highest_severity(
            alerts
        )

        maximum_risk = max(
            (
                int(alert.get("risk_score", 0) or 0)
                for alert in alerts
            ),
            default=0
        )

        source_ips = sorted({
            self.normalize_source(alert)
            for alert in alerts
        })

        rule_ids = sorted({
            str(alert.get("rule_id", "UNKNOWN"))
            for alert in alerts
        })

        titles = [
            str(alert.get("title", "Security Alert"))
            for alert in alerts
        ]

        return {

            "incident_id": (
                f"INCIDENT-{self.incident_counter:04d}"
            ),

            "title": (
                "Multiple Suspicious Network Activities"
                if len(alerts) > 1
                else titles[0]
            ),

            "source_ips": source_ips,

            "total_alerts": len(alerts),

            "rule_ids": rule_ids,

            "maximum_risk_score": maximum_risk,

            "severity": highest_severity,

            "priority": self.get_priority(
                highest_severity
            ),

            "status": "OPEN",

            "alerts": alerts
        }

    def analyze(self, alerts):

        if not isinstance(alerts, list):
            raise TypeError("Alerts must be provided as a list.")

        grouped_alerts = defaultdict(list)

        invalid_alerts = 0

        for index, alert in enumerate(alerts):

            if not isinstance(alert, dict):
                invalid_alerts += 1
                continue

            key = self.get_correlation_key(
                alert,
                index
            )

            grouped_alerts[key].append(alert)

        incidents = []

        for grouped in grouped_alerts.values():

            incidents.append(
                self.create_incident(grouped)
            )

        # Highest-risk incidents appear first.
        incidents.sort(
            key=lambda incident: (
                self.SEVERITY_RANK.get(
                    incident["severity"], 1
                ),
                incident["maximum_risk_score"]
            ),
            reverse=True
        )

        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        for incident in incidents:

            severity = incident["severity"]

            if severity in severity_counts:
                severity_counts[severity] += 1

        return {

            "summary": {
                "total_incidents": len(incidents),

                "total_alerts": sum(
                    incident["total_alerts"]
                    for incident in incidents
                ),

                "critical_incidents": severity_counts["CRITICAL"],

                "high_incidents": severity_counts["HIGH"],

                "medium_incidents": severity_counts["MEDIUM"],

                "low_incidents": severity_counts["LOW"],

                "invalid_alerts": invalid_alerts
            },

            "incidents": incidents
        }
    