class SeverityEngine:
    """
    SCOPE - Severity Engine

    Evaluates threat detection findings and assigns:
    - Risk scores
    - Severity levels
    - Investigation priorities
    - Confidence indicators

    Scores are heuristic and do not prove malicious activity.
    """

    RULE_WEIGHTS = {
        "SCOPE-THREAT-001": 70,  # Possible port scanning
        "SCOPE-THREAT-002": 75,  # High TCP SYN activity
        "SCOPE-THREAT-003": 50,  # High ICMP activity
        "SCOPE-THREAT-004": 45,  # Sensitive service communication
        "SCOPE-THREAT-005": 50   # High traffic volume
    }

    SEVERITY_LEVELS = {
        "CRITICAL": 80,
        "HIGH": 60,
        "MEDIUM": 35,
        "LOW": 0
    }

    PRIORITIES = {
        "CRITICAL": "IMMEDIATE",
        "HIGH": "HIGH",
        "MEDIUM": "MODERATE",
        "LOW": "INFORMATIONAL"
    }

    def calculate_score(self, alert):

        rule_id = alert.get("rule_id", "")

        base_score = self.RULE_WEIGHTS.get(rule_id, 20)

        # Preserve a higher existing severity baseline.
        existing_severity = str(
            alert.get("severity", "LOW")
        ).upper()

        severity_baselines = {
            "CRITICAL": 85,
            "HIGH": 65,
            "MEDIUM": 40,
            "LOW": 15
        }

        baseline = severity_baselines.get(
            existing_severity,
            15
        )

        return max(base_score, baseline)

    def classify_severity(self, score):

        if score >= 80:
            return "CRITICAL"

        if score >= 60:
            return "HIGH"

        if score >= 35:
            return "MEDIUM"

        return "LOW"

    @staticmethod
    def calculate_confidence(alert):

        evidence = alert.get("evidence")

        if not isinstance(evidence, dict) or not evidence:
            return "LOW"

        if alert.get("rule_id") in (
            "SCOPE-THREAT-001",
            "SCOPE-THREAT-002"
        ):
            return "MEDIUM"

        if alert.get("rule_id") in (
            "SCOPE-THREAT-003",
            "SCOPE-THREAT-004",
            "SCOPE-THREAT-005"
        ):
            return "MEDIUM"

        return "LOW"

    def analyze(self, alerts):

        if not isinstance(alerts, list):
            raise TypeError("Alerts must be provided as a list.")

        processed_alerts = []

        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        total_risk_score = 0
        invalid_alerts = 0

        for alert in alerts:

            if not isinstance(alert, dict):
                invalid_alerts += 1
                continue

            risk_score = self.calculate_score(alert)

            severity = self.classify_severity(
                risk_score
            )

            confidence = self.calculate_confidence(
                alert
            )

            enriched_alert = {
                **alert,

                "risk_score": risk_score,

                "severity": severity,

                "confidence": confidence,

                "priority": self.PRIORITIES[severity]
            }

            processed_alerts.append(enriched_alert)

            severity_counts[severity] += 1

            total_risk_score += risk_score

        # Highest-risk findings appear first.
        processed_alerts.sort(
            key=lambda item: item["risk_score"],
            reverse=True
        )

        average_risk_score = (
            round(
                total_risk_score / len(processed_alerts),
                2
            )
            if processed_alerts else 0
        )

        return {

            "summary": {
                "total_alerts": len(processed_alerts),

                "critical_alerts": severity_counts["CRITICAL"],

                "high_alerts": severity_counts["HIGH"],

                "medium_alerts": severity_counts["MEDIUM"],

                "low_alerts": severity_counts["LOW"],

                "average_risk_score": average_risk_score,

                "invalid_alerts": invalid_alerts
            },

            "alerts": processed_alerts
        }