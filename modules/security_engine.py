from datetime import datetime


class SentinelSecurityEngine:

    def __init__(self):
        self.events = []

    def analyze_event(self, event):
        """
        Analyze a defensive security event.
        Returns a classification, severity, score, and explanation.
        """

        event = str(event).lower()

        severity = "LOW"
        score = 10
        findings = []

        rules = [
            {
                "keywords": ["multiple failed login", "brute force"],
                "severity": "HIGH",
                "score": 85,
                "finding": "Possible credential attack pattern"
            },
            {
                "keywords": ["unauthorized access", "privilege escalation"],
                "severity": "CRITICAL",
                "score": 95,
                "finding": "Potential unauthorized access or privilege abuse"
            },
            {
                "keywords": ["malware detected", "malicious file"],
                "severity": "CRITICAL",
                "score": 100,
                "finding": "Potential malware activity reported"
            },
            {
                "keywords": ["suspicious login", "unusual login"],
                "severity": "MEDIUM",
                "score": 55,
                "finding": "Unusual authentication activity"
            },
            {
                "keywords": ["port scan", "network scan"],
                "severity": "MEDIUM",
                "score": 50,
                "finding": "Possible network reconnaissance"
            },
            {
                "keywords": ["configuration change"],
                "severity": "LOW",
                "score": 25,
                "finding": "System configuration changed"
            }
        ]

        for rule in rules:
            for keyword in rule["keywords"]:
                if keyword in event:
                    findings.append(rule["finding"])

                    if rule["score"] > score:
                        score = rule["score"]
                        severity = rule["severity"]

        if not findings:
            findings.append("No known suspicious pattern matched")

        result = {
            "id": len(self.events) + 1,
            "timestamp": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "event": event,
            "severity": severity,
            "risk_score": score,
            "findings": findings,
            "status": "ANALYZED"
        }

        self.events.append(result)

        return result

    def calculate_security_score(self, events=None):

        if events is None:
            events = self.events

        if not events:
            return 100

        critical = sum(
            1 for e in events
            if e["severity"] == "CRITICAL"
        )

        high = sum(
            1 for e in events
            if e["severity"] == "HIGH"
        )

        medium = sum(
            1 for e in events
            if e["severity"] == "MEDIUM"
        )

        score = 100 - (
            critical * 25 +
            high * 15 +
            medium * 5
        )

        return max(0, min(100, score))

    def get_summary(self):

        return {
            "total_events": len(self.events),
            "critical": sum(
                1 for e in self.events
                if e["severity"] == "CRITICAL"
            ),
            "high": sum(
                1 for e in self.events
                if e["severity"] == "HIGH"
            ),
            "medium": sum(
                1 for e in self.events
                if e["severity"] == "MEDIUM"
            ),
            "low": sum(
                1 for e in self.events
                if e["severity"] == "LOW"
            ),
            "security_score": self.calculate_security_score()
        }


security_engine = SentinelSecurityEngine()
