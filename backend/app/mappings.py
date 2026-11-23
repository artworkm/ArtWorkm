QUERY_FOR_LABEL = {
    "BruteForce": (
        "brute force password guessing repeated failed logins mitigation"
    ),
    "SQLInjection": (
        "SQL injection attack on web application prevention and response"
    ),
    "DoS": (
        "network denial of service attack mitigation"
    ),
    "DDoS": (
        "distributed denial of service flood mitigation"
    ),
    "PortScan": (
        "network service discovery port scanning reconnaissance"
    ),
    "WebAttack": (
        "web application attack exploiting public-facing application"
    ),
    "Bot": (
        "botnet command and control communication infected host"
    ),
}


ATTACK_HINT = {
    "BruteForce": "T1110 Brute Force",
    "SQLInjection": "T1190 Exploit Public-Facing Application",
    "WebAttack": "T1190 Exploit Public-Facing Application",
    "PortScan": (
        "T1046 Network Service Discovery "
        "(also T1595 Active Scanning)"
    ),
    "DoS": (
        "T1499 Endpoint Denial of Service / "
        "T1498 Network Denial of Service"
    ),
    "DDoS": "T1498 Network Denial of Service",
    "Bot": (
        "T1071 Application Layer Protocol "
        "(command and control)"
    ),
}


DEFAULT_ACTIONS = {
    "BruteForce": [
        "Check whether any login from this IP succeeded after the failures.",
        "Review the targeted accounts and require a password reset if a success was seen.",
        "Rate-limit or temporarily block the source IP at the firewall.",
        "Enable multi-factor authentication on the targeted accounts.",
    ],
    "SQLInjection": [
        "Review the targeted endpoint for unsanitized inputs.",
        "Switch affected queries to parameterized statements.",
        "Block the source IP at the web application firewall.",
        "Check database logs for unexpected queries or data access.",
    ],
    "WebAttack": [
        "Review web server logs for the targeted URLs and responses.",
        "Patch or harden the affected application component.",
        "Block the source IP at the web application firewall.",
    ],
    "PortScan": [
        "Confirm the scan was not an authorized vulnerability scan.",
        "Review which ports and services were probed and close unnecessary ones.",
        "Monitor the source IP for follow-up exploitation attempts.",
    ],
    "DoS": [
        "Check service availability and resource usage on the targeted host.",
        "Apply rate limiting on the affected service.",
        "Block the source IP at the firewall if the traffic is confirmed malicious.",
    ],
    "DDoS": [
        "Engage upstream filtering or the hosting provider's DDoS protection.",
        "Enable rate limiting and connection limits.",
        "Block the most active source ranges at the network edge.",
    ],
    "Bot": [
        "Isolate the suspected infected host from the network.",
        "Scan the host for malware and review outbound connections to unusual destinations.",
        "Reset credentials that were used on the host.",
    ],
}
