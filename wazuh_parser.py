import json
import sys
from collections import Counter

ALERTS_LOG = "/var/ossec/logs/alerts/alerts.json"

def parse_alerts(filepath):
    alerts = []
    try:
        with open(filepath, 'r', errors='replace') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    alerts.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        print(f"[!] File not found: {filepath}")
        print("[*] Make sure Wazuh is installed and generating alerts.")
        sys.exit(1)
    return alerts

def print_summary(alerts):
    if not alerts:
        print("[*] No alerts found.")
        return
    level_counts = Counter()
    rule_counts  = Counter()
    agent_counts = Counter()
    for alert in alerts:
        rule  = alert.get("rule", {})
        agent = alert.get("agent", {})
        level_counts[rule.get("level", 0)] += 1
        rule_counts[rule.get("description", "Unknown")] += 1
        agent_counts[agent.get("name", "Unknown")] += 1

    print(f"\n{'='*50}")
    print(f"  WAZUH ALERT SUMMARY  |  Total: {len(alerts)}")
    print(f"{'='*50}")
    print("\n[*] By severity level:")
    for level in sorted(level_counts.keys(), reverse=True):
        label = "CRITICAL" if level>=12 else "HIGH" if level>=8 else "MEDIUM" if level>=5 else "LOW"
        print(f"    Level {level:>2} ({label:<8}): {level_counts[level]}")
    print("\n[*] Top 5 rules triggered:")
    for rule, count in rule_counts.most_common(5):
        print(f"    {count:>4}x  {rule}")
    print("\n[*] Alerts per agent:")
    for agent, count in agent_counts.most_common():
        print(f"    {count:>4}  {agent}")

if __name__ == "__main__":
    filepath = sys.argv[1] if len(sys.argv) > 1 else ALERTS_LOG
    alerts = parse_alerts(filepath)
    print_summary(alerts)
