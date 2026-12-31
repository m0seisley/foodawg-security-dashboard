"""Recover last available public state after cache eviction."""
import json, pathlib, sys
from archive import snapshot_date
ROOT=pathlib.Path(__file__).resolve().parents[1]
folder=pathlib.Path(sys.argv[1])
candidates=sorted((p for p in folder.iterdir() if p.is_file() and snapshot_date(p)),reverse=True)
if candidates:
    last=json.loads(candidates[0].read_text())
    cache=ROOT/".cache/state.json"
    if not cache.exists():
        cache.parent.mkdir(parents=True,exist_ok=True)
        cache.write_text(json.dumps(last["state"]))
        print("Recovered previous public state from committed archive.")
