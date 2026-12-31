"""Public snapshot archive: one latest capture per UK calendar date."""
from __future__ import annotations
import datetime as dt
import json
from pathlib import Path
from zoneinfo import ZoneInfo
import re
DATE = re.compile(r"\d{4}-\d{2}-\d{2}\.json\Z")
def settings(root: Path):
    cfg = json.loads((root / "content/archive.json").read_text())
    retention = cfg["retention_days"]
    if type(retention) is not int or not 1 <= retention <= 90:
        raise ValueError("archive retention_days must be an integer from 1 to 90")
    return retention, ZoneInfo(cfg["timezone"])
def day_for(stamp, zone):
    moment = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise ValueError("snapshot timestamp must include timezone")
    return moment.astimezone(zone).date()
def snapshot_date(path):
    if not DATE.fullmatch(path.name): return None
    try: return dt.date.fromisoformat(path.stem)
    except ValueError: return None
def save_capture(folder, payload, retention, zone):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    date = day_for(payload["built"], zone)
    cutoff = date - dt.timedelta(days=retention - 1)
    target = folder / (str(date) + ".json")
    if target.exists():
        previous = json.loads(target.read_text())
        if dt.datetime.fromisoformat(previous["built"]) > dt.datetime.fromisoformat(payload["built"]):
            raise ValueError("Refusing to overwrite newer archive capture")
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False))
    tmp.replace(target)
    for f in folder.iterdir():
        d = snapshot_date(f)
        if f.is_file() and d and d < cutoff: f.unlink()
    return date
def list_captures(folder, latest, retention, zone):
    if not folder or not Path(folder).exists(): return []
    cutoff = latest - dt.timedelta(days=retention - 1)
    captures = []
    for f in Path(folder).iterdir():
        day = snapshot_date(f)
        if not day or not f.is_file() or not cutoff <= day <= latest: continue
        data = json.loads(f.read_text())
        if day_for(data["built"], zone) != day:
            raise ValueError(f"Archive date does not match snapshot timestamp: {f.name}")
        captures.append((str(day), data))
    return sorted(captures, reverse=True)
