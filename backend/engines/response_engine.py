class ResponseEngine:
    """
    SCOPE - Response Engine

    Generates defensive response recommendations
    based on security alerts and their severity.

    This engine recommends actions only.
    It does not execute firewall changes or block IPs.
    """

    RESPONSE_RULES = {

        "SCOPE-THREAT-001": {
            "title": "Possible Port Scanning",
            "actions": [
                "Investigate the source IP address.",
                "Review firewall and network connection logs.",
                "Identify the ports and services being scanned.",
                "Verify whether the scanning activity is authorized."
            ]
        },

        "SCOPE-THREAT-002": {
            "title": "High TCP SYN Activity",
            "actions": [
                "Investigate unusual TCP connection attempts.",
                "Review SYN traffic patterns and connection rates.",
                "Check firewall and intrusion prevention logs.",
                "Verify whether SYN flood protection is configured."
            ]
        },

        "SCOPE-THREAT-003": {
            "title": "High ICMP Activity",
            "actions": [
                "Investigate unusual ICMP traffic.",
                "Identify the source and destination addresses.",
                "Review ICMP traffic volume and frequency.",
                "Check whether the activity is part of authorized diagnostics."
            ]
        },

        "SCOPE-THREAT-004": {
            "title": "Suspicious Service Port",
            "actions": [
                "Identify the service using the suspicious port.",
                "Verify whether the service is authorized.",
                "Review service exposure and access controls.",
                "Disable unnecessary services through an authorized administrator."
            ]
        },

        "SCOPE-THREAT-005": {
            "title": "High Source Traffic Volume",
            "actions": [
                "Investigate the source generating high traffic volume.",
                "Identify the most frequently contacted destinations.",
                "Review bandwidth consumption and traffic patterns.",
                "Check the source system for unusual processes or activity."
            ]
        }

    }

    SEVERITY_ACTIONS = {

        "CRITICAL": [
            "Escalate immediately to the security response team.",
            "Preserve relevant network and system evidence.",
            "Begin incident investigation and containment planning."
        ],

        "HIGH": [
            "Prioritize investigation of this alert.",
            "Collect supporting network and system evidence.",
            "Review related alerts for possible correlation."
        ],

        "MEDIUM": [
            "Investigate the activity and validate the detection.",
            "Review related network events.",
            "Monitor the source for repeated suspicious behavior."
        ],

        "LOW": [
            "Record the detection for security monitoring.",
            "Review the activity during routine investigation."
        ],

        "UNKNOWN": [
            "Review the alert details manually.",
            "Validate the detection before taking action."
        ]

    }

    def __init__(self):

        self.severity_order = {
            "CRITICAL": 4,
            "HIGH": 3,
            "MEDIUM": 2,
            "LOW": 1,
            "UNKNOWN": 0
        }

    def generate_response(self, alert):

        if not isinstance(alert, dict):
            raise TypeError("Alert must be a dictionary.")

        rule_id = alert.get("rule_id", "UNKNOWN")

        severity = str(
            alert.get("severity", "UNKNOWN")
        ).upper()

        if severity not in self.SEVERITY_ACTIONS:
            severity = "UNKNOWN"

        rule = self.RESPONSE_RULES.get(
            rule_id,
            {
                "title": "General Security Alert",
                "actions": [
                    "Investigate the alert source.",
                    "Review associated network traffic.",
                    "Validate the detection using supporting evidence."
                ]
            }
        )

        actions = list(rule["actions"])

        actions.extend(
            self.SEVERITY_ACTIONS[severity]
        )

        # Remove duplicate recommendations while preserving order.
        actions = list(dict.fromkeys(actions))

        return {

            "alert_id": alert.get("alert_id"),

            "rule_id": rule_id,

            "title": rule["title"],

            "source_ip": alert.get("source_ip"),

            "severity": severity,

            "risk_score": alert.get("risk_score", 0),

            "confidence": alert.get("confidence", "UNKNOWN"),

            "priority": self.get_priority(severity),

            "recommended_actions": actions,

            "execution_status": "NOT_EXECUTED",

            "requires_analyst_review": True

        }

    def get_priority(self, severity):

        priority_mapping = {
            "CRITICAL": "IMMEDIATE",
            "HIGH": "HIGH",
            "MEDIUM": "MODERATE",
            "LOW": "LOW",
            "UNKNOWN": "UNCLASSIFIED"
        }

        return priority_mapping.get(
            severity,
            "UNCLASSIFIED"
        )

    def analyze(self, alerts):

        if not isinstance(alerts, list):
            raise TypeError("Alerts must be provided as a list.")

        responses = []

        for alert in alerts:

            if not isinstance(alert, dict):
                continue

            response = self.generate_response(alert)

            responses.append(response)

        # Sort responses by severity.
        responses.sort(
            key=lambda item: self.severity_order.get(
                item["severity"], 0
            ),
            reverse=True
        )

        summary = {
            "total_alerts": len(responses),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "unknown": 0,
            "requires_analyst_review": len(responses)
        }

        for response in responses:

            severity = response["severity"].lower()

            summary[severity] += 1

        return {

            "summary": summary,

            "responses": responses,

            "execution_policy": {
                "automatic_execution": False,
                "analyst_approval_required": True
            }

        }