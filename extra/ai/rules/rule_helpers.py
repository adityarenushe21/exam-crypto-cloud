# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Small helpers shared by the 8 rule files in this folder.
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
START = datetime(2026, 12, 10, 4, 0, tzinfo=timezone.utc)       # 09:30 IST (exam opens 10:00)


def event(minute, who, action, result="SUCCESS", reason=None, paper=None, start=START):
    """One audit log event, 'minute' minutes after the start time."""
    return {"time": start + timedelta(minutes=minute), "who": who, "action": action,
            "result": result, "reason": reason, "paper": paper}


def recent(events, who, now, minutes):
    """This person's events in the last `minutes` minutes (only the past, never the future)."""
    return [e for e in events if e["who"] == who and timedelta(0) <= now - e["time"] <= timedelta(minutes=minutes)]


def replay(title, events, check):
    """Feed events one by one and print what the rule says after each one."""
    print(title)
    seen = []
    for e in events:
        seen.append(e)
        count, fired = check(seen, e)
        t = e["time"].astimezone(IST).strftime("%H:%M")
        what = e["action"] + (f" -> {e['reason']}" if e["reason"] else f" -> {e['result']}")
        print(f"  {t}  {e['who']:<6} {what:<45} count={count:<3} {'FIRES' if fired else '-'}")
    print()
