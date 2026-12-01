from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from aegissoc.models import Alert


def normalize_wazuh(event: dict[str, Any]) -> Alert:
    """Convert one raw Wazuh alert (a parsed alerts.json line) into an Alert.

    Raises KeyError, ValueError, TypeError or AttributeError on malformed events.
    The event is untrusted input, so we never assume its shape.
    """
    rule = event.get("rule", {})
    data = event.get("data", {})
    agent = event.get("agent", {})
    mitre = rule.get("mitre", {})

    techniques = mitre.get("id", [])
    if isinstance(techniques, str):
        techniques = [techniques]

    raw_ts = event.get("timestamp")
    if raw_ts:
        timestamp = datetime.strptime(raw_ts, "%Y-%m-%dT%H:%M:%S.%f%z")
    else:
        timestamp = datetime.now(UTC)

    return Alert(
        id=str(event["id"]),
        timestamp=timestamp,
        source="wazuh",
        rule_id=str(rule.get("id", "unknown")),
        rule_name=str(rule.get("description", "unknown")),
        level=int(rule.get("level", 0)),
        attack_techniques=list(techniques),
        host=agent.get("name"),
        user=data.get("srcuser") or data.get("dstuser"),
        src_ip=data.get("srcip"),
        raw=event,
    )