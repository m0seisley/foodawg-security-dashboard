"""Public-only NVD/CISA and release collection. No tenant access."""
from __future__ import annotations
import datetime as dt
import json
import os
from pathlib import Path
import re
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
UTC = dt.timezone.utc
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
       "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"]
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}\Z")
last_nvd = 0.0

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = urllib.request.build_opener(NoRedirect)

def stamp(t):
    return t.isoformat(timespec="seconds").replace("+00:00", "Z")

def parse(t):
    result = dt.datetime.fromisoformat(t.replace("Z", "+00:00"))
    return result.replace(tzinfo=UTC) if result.tzinfo is None else result

def get(url, as_json=True):
    global last_nvd
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or u.username or u.password or u.port not in (443, None):
        raise ValueError("Invalid source URL")
    headers = {"User-Agent": "Foodawg-Security-Dashboard/1.0", "Accept": "application/json" if as_json else "*/*"}
    if u.hostname == "services.nvd.nist.gov" and os.getenv("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    if u.hostname == "api.github.com" and os.getenv("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    for attempt in range(3):
        if u.hostname == "services.nvd.nist.gov":
            time.sleep(max(0, 6.1 - (time.monotonic() - last_nvd)))
            last_nvd = time.monotonic()
        try:
            t = time.monotonic()
            with opener.open(urllib.request.Request(url, headers=headers), timeout=45) as response:
                raw = response.read(64_000_001)
                if len(raw) > 64_000_000: raise ValueError("Response exceeds configured size limit")
                return (json.loads(raw) if as_json else raw.decode("utf-8", "replace"),
                        response.status, round((time.monotonic()-t)*1000))
        except urllib.error.HTTPError as e:
            if e.code not in (403, 429, 500, 502, 503, 504) or attempt == 2: raise
            delay = e.headers.get("Retry-After", "")
            time.sleep(min(60, int(delay)) if delay.isdigit() else 5*(attempt+1))
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2: raise
            time.sleep(5*(attempt+1))

def problem(e):
    if isinstance(e, urllib.error.HTTPError): return f"HTTP {e.code}"
    return type(e).__name__

def nvd(params):
    return get(NVD+"?"+urllib.parse.urlencode(params))[0]

def probe(now):
    result = {"observed":stamp(now), "feeds":[]}
    for key, url, as_json in [("website","https://nvd.nist.gov/",False),("api",NVD+"?resultsPerPage=1",True)]:
        try:
            body, code, ms = get(url, as_json)
            entry = {"state":"Reachable","http":code,"ms":ms}
            if as_json:
                if not isinstance(body.get("totalResults"),int) or not isinstance(body.get("vulnerabilities"),list):
                    raise ValueError("Unexpected API response")
                entry.update(total=body["totalResults"],timestamp=body.get("timestamp"))
        except Exception as e:
            entry = {"state":"Rate limited / blocked" if isinstance(e,urllib.error.HTTPError) and e.code in (403,429) else "Probe failed","detail":problem(e)}
            if isinstance(e,urllib.error.HTTPError): entry["http"]=e.code
        result[key]=entry
    for name in ("recent","modified",str(now.year)):
        entry={"name":name}
        try:
            text, _, _=get(f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{name}.meta",False)
            ts=next(line.split(":",1)[1].strip() for line in text.splitlines() if line.startswith("lastModifiedDate:"))
            entry.update(timestamp=stamp(parse(ts)),age_hours=round((now-parse(ts)).total_seconds()/3600,1),state="Observed")
        except Exception as e: entry.update(state="Probe failed",detail=problem(e))
        result["feeds"].append(entry)
    return result

def fetch_window(start,end,field):
    result=[]
    index=0
    while True:
        response=nvd({field+"StartDate":stamp(start),field+"EndDate":stamp(end),"startIndex":index,"resultsPerPage":2000})
        total=response["totalResults"]
        rows=response["vulnerabilities"]
        if type(total) is not int or total<0 or total>200_000 or response.get("startIndex")!=index or not isinstance(rows,list):
            raise ValueError("Invalid pagination")
        if index+len(rows)>total or (not rows and index<total):
            raise ValueError("Incomplete pagination")
        result.extend(row["cve"] for row in rows)
        index+=len(rows)
        if index==total: return result

def metrics(cve):
    result=[]
    for key,version in (("cvssMetricV40","4.0"),("cvssMetricV31","3.1"),("cvssMetricV30","3.0"),("cvssMetricV2","2.0")):
        for record in cve.get("metrics",{}).get(key,[]):
            cvss=record.get("cvssData",{})
            score=cvss.get("baseScore")
            if type(score) not in (int,float) or not 0<=score<=10: continue
            result.append({"score":score,"version":version,"source":record.get("source","Unknown"),"vector":cvss.get("vectorString","Unknown")})
    return result

def catalog():
    for url in KEV:
        try:
            data=get(url)[0]
            if not isinstance(data["vulnerabilities"],list) or not data["vulnerabilities"] or not data.get("catalogVersion"):
                raise ValueError("Unexpected KEV catalogue")
            return data
        except Exception: pass
    raise RuntimeError("Both public KEV sources unavailable")

def combine(cves,kev,start):
    known={r["cveID"]:r for r in kev["vulnerabilities"] if CVE_ID.fullmatch(r.get("cveID",""))}
    current={c["id"]:c for c in cves if CVE_ID.fullmatch(c.get("id",""))}
    # Include newly listed KEVs even if they fell outside NVD's rolling window.
    ids=set(current)|{i for i,k in known.items() if k.get("dateAdded","")>=start.date().isoformat()}
    output=[]
    for i in ids:
        c=current.get(i,{})
        if c.get("vulnStatus","").lower()=="rejected": continue
        k=known.get(i,{})
        m=metrics(c)
        score=max((x["score"] for x in m),default=None)
        if not k and (score is None or score<7): continue
        description=next((x["value"] for x in c.get("descriptions",[]) if x.get("lang")=="en"),k.get("shortDescription","See NVD and vendor advisories."))
        vendor=next((r["url"] for r in c.get("references",[]) if "Vendor Advisory" in r.get("tags",[]) and r.get("url","").startswith("https://")),None)
        output.append({"id":i,"score":score,"metrics":m,"severity":"Critical" if score is not None and score>=9 else "High" if score is not None and score>=7 else "Other" if score is not None else "Unknown",
                       "kev":bool(k),"kev_added":k.get("dateAdded"),"kev_due":k.get("dueDate"),"ransomware":k.get("knownRansomwareCampaignUse"),"description":description,
                       "product":" / ".join(x for x in (k.get("vendorProject"),k.get("product")) if x) or "See NVD/vendor references",
                       "action":k.get("requiredAction","Review vendor guidance, inventory exposure and apply applicable fixes."),"published":c.get("published"),"modified":c.get("lastModified"),
                       "vendor_url":vendor,"url":"https://nvd.nist.gov/vuln/detail/"+i})
    return sorted(output,key=lambda r:(not r["kev"],-(r["score"] if r["score"] is not None else -1),r["id"]))

def release_feed(previous,now):
    repos=json.loads((ROOT/"content/sources.json").read_text())["repositories"]
    start=now-dt.timedelta(days=7)
    rows=[]; failures=[]
    for repo in repos:
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+",repo): raise ValueError("Invalid repository")
        try:
            response=get(f"https://api.github.com/repos/{repo}/releases?per_page=100")[0]
            if not isinstance(response,list): raise ValueError("Unexpected release response")
            for r in response:
                if r.get("draft") or not r.get("published_at") or parse(r["published_at"])<start: continue
                rows.append({"repo":repo,"date":r["published_at"],"tag":r["tag_name"],"summary":(r.get("body") or "")[:1200],"preview":bool(r.get("prerelease")),"url":r["html_url"]})
        except Exception as e:
            failures.append({"source":repo,"detail":problem(e)})
            rows.extend({**r,"retained":True} for r in previous.get("items",[]) if r.get("repo")==repo and parse(r["date"])>=start)
    return {"observed":stamp(now),"items":sorted(rows,key=lambda x:x["date"],reverse=True),"failures":failures,"sources":len(repos),"window_start":stamp(start)}

def main():
    cache=ROOT/".cache/state.json"
    previous=json.loads((cache if cache.exists() else ROOT/"content/seed.json").read_text())
    now=dt.datetime.now(UTC)
    start=now-dt.timedelta(days=7)
    health=probe(now)
    history={x["observed"][:10]:x for x in previous.get("history",[]) if x.get("observed")}
    history[health["observed"][:10]]=health
    state={**previous,"health":health,"history":[history[k] for k in sorted(history)[-30:]]}
    try:
        kev=catalog()
        rows=combine(fetch_window(start,now,"pub")+fetch_window(start,now,"lastMod"),kev,start)
        state.update(cves=rows,cve_refresh={"state":"Current","observed":stamp(now),"window_start":stamp(start),"window_end":stamp(now),"catalog_version":kev["catalogVersion"],"scope":"NVD published or modified in the rolling 7-day window, CVSS ≥7 or CISA KEV; also KEVs added within the window. Highest published score shown."})
    except Exception as e:
        state["cve_refresh"]={**previous.get("cve_refresh",{}),"state":"Refresh failed — last available snapshot","attempted":stamp(now),"detail":problem(e)}
        print("CVE refresh failed; retaining last public snapshot:",problem(e))
    state["releases"]=release_feed(previous.get("releases",{}),now)
    cache.parent.mkdir(parents=True,exist_ok=True)
    tmp=cache.with_suffix(".tmp")
    tmp.write_text(json.dumps(state,ensure_ascii=False))
    tmp.replace(cache)
    print("Public snapshot saved:",state["cve_refresh"]["state"],"CVEs:",len(state["cves"]),"release sources unavailable:",len(state["releases"]["failures"]))

if __name__=="__main__": main()
