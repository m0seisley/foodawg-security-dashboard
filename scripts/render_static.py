"""Generate readable HTML before any JavaScript runs. Every external value is escaped."""
import datetime as dt
from html import escape
import re
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

def e(v):
    return escape(str(v if v is not None else "Unknown"), quote=True)

def stamp(s, uk=False):
    if not s: return "Unknown"
    try:
        d=dt.datetime.fromisoformat(s.replace("Z","+00:00"))
        if d.tzinfo is None: d=d.replace(tzinfo=dt.timezone.utc)
        d=d.astimezone(ZoneInfo("Europe/London") if uk else dt.timezone.utc)
        return d.strftime("%d %b %Y, %H:%M:%S %Z")
    except (ValueError,TypeError): return str(s)

def source(label,url):
    try:
        if urlsplit(url).scheme=="https" and urlsplit(url).hostname:
            return f'<a class="reference" href="{e(url)}" target="_blank" rel="noopener noreferrer">{e(label)} ↗</a>'
    except (TypeError, ValueError, AttributeError): pass
    return ""

def card(label,value,detail,cls="",metric=False):
    return f'<div class="{"metric" if metric else "mini"}"><h3>{e(label)}</h3><strong class="{cls}">{e(value)}</strong><small>{e(detail)}</small></div>'

def pill(v,cls="blue"): return f'<span class="pill {cls}">{e(v)}</span>'
def health(v):
    v=v or {}
    return " · ".join(str(x) for x in [v.get("state","Unknown"),f'HTTP {v["http"]}' if v.get("http") else "",f'{v["ms"]} ms' if v.get("ms") is not None else "",v.get("detail","")] if x)

def static_content(d):
    state=d["state"]; brief=d["brief"]; h=state.get("health",{}); refresh=state.get("cve_refresh",{}); rows=state.get("cves",[])
    a=d["archive"]; archived=bool(a["selected"]); rel=state.get("releases",{})
    out={}
    out["build-label"]="Archived capture" if archived else "Dashboard generated"
    out["built"]=e(stamp(d["built"],True));out["built-utc"]=e(stamp(d["built"]))
    out["clock"]=e(stamp(d["built"],True))+" (at generation)"
    out["archive-title"]=e("Archive: "+a["selected"] if archived else "Current dashboard")
    out["archive-note"]=e(f'{len(a["entries"])} daily captures · {a["retention_days"]} calendar days retained' if a["entries"] else f'No saved archive days in this preview. Retention on deployment: {a["retention_days"]} days.')
    paths=[]
    if archived: paths.append('<li><a href="../../index.html">Latest dashboard</a></li>')
    for item in a["entries"]:
        date=item["date"]
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}",date): continue
        path=("../" if archived else "archive/")+date+"/index.html"
        paths.append(f'<li><a href="{path}">{date} · {e(stamp(item["captured"],True))}</a></li>')
    out["archive-links"]='<details><summary>Browse saved dates</summary><ul>'+''.join(paths)+'</ul></details>' if paths else '<small>Archived reports appear here after scheduled captures.</small>'
    out["cve-time"]=e("CVE snapshot: "+stamp(refresh.get("observed"),True))
    out["nvd-time"]=e("NVD observation: "+stamp(h.get("observed"),True))
    out["brief-time"]=e("Reviewed brief: "+brief.get("date","Unknown"))
    out["freshness"]=e(("Historical capture — not current · " if archived else "")+refresh.get("state","Unknown")+" · Last CVE snapshot: "+stamp(refresh.get("observed"))+(" · "+refresh["detail"] if refresh.get("detail") else ""))
    out["scope"]=e(refresh.get("scope","No data")+(" · "+stamp(refresh["window_start"])+" → "+stamp(refresh.get("window_end")) if refresh.get("window_start") else ""))
    out["metrics"]=card("Critical CVEs",sum(r.get("severity")=="Critical" for r in rows),"Published CVSS ≥ 9.0, snapshot only","red",True)+card("High CVEs",sum(r.get("severity")=="High" for r in rows),"Published CVSS 7.0–8.9","amber",True)+card("CISA KEV listed",sum(bool(r.get("kev")) for r in rows),"Known exploitation in snapshot","red",True)+card("Tenant exposure","Unknown","Defender execution required","blue",True)
    items=[]
    for i,r in enumerate(rows):
        sev=r.get("severity","Unknown")
        scores="".join(f'<small>{e(m.get("score"))} · v{e(m.get("version"))} · {e(m.get("source"))} · {e(m.get("vector"))}</small>' for m in r.get("metrics",[]))
        score=pill(sev,"red" if sev=="Critical" else "amber" if sev=="High" else "blue")+f'<strong>{e(r.get("score"))}</strong>'
        if scores: score+='<details><summary>Score sources &amp; vectors</summary>'+scores+'</details>'
        kev=pill("Listed" if r.get("kev") else "Not confirmed","red" if r.get("kev") else "blue")
        if r.get("kev"): kev+=f'<small>Added: {e(r.get("kev_added"))}</small>'+ (f'<small>Federal due: {e(r["kev_due"])}</small>' if r.get("kev_due") else "")
        detail_link=("<a class=\"cve-id\" href=\""+("../../" if archived else "")+"cve/"+e(r["id"])+"/index.html\">"+e(r["id"])+"</a>") if re.fullmatch(r"CVE-\d{4}-\d{4,}",r.get("id","")) else e(r.get("id"))
        items.append(f'<tr data-record="{i}" data-severity="{e(sev)}" data-kev="{"yes" if r.get("kev") else "no"}"><td><strong>{detail_link}</strong><small>{e(r.get("product"))}</small><div class="references">{source("NVD record",r.get("url"))} {source("Vendor advisory",r.get("vendor_url"))}</div></td><td>{score}</td><td>{kev}</td><td><p><strong>Summary:</strong> {e(r.get("description"))}</p><p><strong>Recommended action:</strong> {e(r.get("action"))}</p></td></tr>')
    out["cve-rows"]="".join(items) or '<tr><td colspan="4">No CVE records in this snapshot.</td></tr>'
    out["results"]=e(f'{len(rows)} CVEs · complete snapshot below')
    out["health-time"]=e("Observation: "+stamp(h.get("observed")))
    out["health-cards"]="".join(card(label,h.get(k,{}).get("state","Unknown"),health(h.get(k)),"green" if h.get(k,{}).get("state")=="Reachable" else "amber") for k,label in [("website","NVD website"),("api","CVE API")])+card("Catalogue records",f'{h["api"]["total"]:,}' if isinstance(h.get("api",{}).get("total"),int) else "Unknown","One point-in-time API response")+card("Continuous uptime","Unknown","Daily probes only")
    out["feeds"]="".join(card(f.get("name"),str(f["age_hours"])+" h" if f.get("age_hours") is not None else "Unknown",stamp(f["timestamp"]) if f.get("timestamp") else f.get("detail","No timestamp"),"amber" if (f.get("age_hours") or 0)>3 else "blue") for f in h.get("feeds",[])) or '<p>No feed observations.</p>'
    out["history"]="".join(f'<tr><td>{e(stamp(x.get("observed")))}</td><td>{e(health(x.get("website")))}</td><td>{e(health(x.get("api")))}</td></tr>' for x in reversed(state.get("history",[]))) or '<tr><td colspan="3">No historic probes.</td></tr>'
    out["queries"]="".join(f'<details class="query" open><summary>{e(name)}</summary><pre><code>{e(q)}</code></pre><button type="button" class="copy-query" hidden>Copy KQL</button></details>' for name,q in d["queries"].items())
    out["brief-meta"]=e(brief.get("window","")+" · "+brief.get("provenance",""))
    out["brief"]="".join(f'<article class="brief-card">{pill(r["category"],"blue" if r["category"] in ("Emerging","Pilot") else "amber")}<h3>{e(r["product"])}</h3><p><strong>What changed:</strong> {e(r["change"])}</p><p><strong>Why it matters:</strong> {e(r["impact"])}</p><p><strong>Recommended action:</strong> {e(r["action"])}</p>{source("Source",r["url"])}</article>' for r in brief["items"]) or '<p>No reviewed briefing available.</p>'
    out["release-meta"]=e("Rolling 7 days · observed "+stamp(rel.get("observed"))+f' · {rel.get("sources",0)-len(rel.get("failures",[]))}/{rel.get("sources",0)} sources reachable.' if rel.get("observed") else "No live release collection yet. The reviewed weekly brief above is included in full; the publishing pipeline will populate this table.")
    out["release-failures"]=e("Unavailable sources (retained rows marked stale): "+", ".join(f'{f["source"]} ({f["detail"]})' for f in rel["failures"])) if rel.get("failures") else ""
    out["releases"]="".join(f'<tr><td>{e(r["repo"])}</td><td><strong>{e(r["tag"])}</strong><p class="release-summary">{e(r.get("summary") or "No release summary supplied.")}</p>{source("Release reference",r.get("url"))}</td><td>{e(stamp(r["date"]))}</td><td>{e(("Prerelease" if r.get("preview") else "Stable")+(" · retained/stale" if r.get("retained") else ""))}</td></tr>' for r in rel.get("items",[])) or '<tr><td colspan="4">No release records available in this snapshot.</td></tr>'
    out["sources"]="".join(source(s["name"],s["url"]) for s in d["sources"]["manual_sources"])
    return out

def populate(template,d):
    for id_,markup in static_content(d).items():
        pattern=r'(<([a-z0-9]+)\b[^>]*\bid="'+re.escape(id_)+r'"[^>]*>)(.*?)(</\2>)'
        template,n=re.subn(pattern,lambda m:m[1]+markup+m[4],template,count=1,flags=re.S)
        if n!=1: raise ValueError(f"Missing static target {id_}")
    return template
