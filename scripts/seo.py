"""Public-only static SEO pages and retained-history search. No server/API required."""
from __future__ import annotations
from collections import defaultdict
import hashlib, base64, json, re, shutil
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET
from render_static import e, stamp, source
ID = re.compile(r"CVE-\d{4}-\d{4,}\Z")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
ROOT = Path(__file__).resolve().parents[1]

def base_url(value):
    if not value: return ""
    url=urlsplit(value)
    if (url.scheme!="https" or not url.hostname or url.username or url.password or url.query or url.fragment or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::443)?(?:/[A-Za-z0-9._~-]+)*/?",value)
            or any(x in (".","..") for x in url.path.split("/"))):
        raise ValueError("SITE_URL must be an absolute HTTPS site URL without query/fragment")
    return value.rstrip("/")+"/"

def meta(title,description,base,path=""):
    canonical=f'<link rel="canonical" href="{e(base+path)}">' if base else ""
    return f'<title>{e(title)}</title><meta name="description" content="{e(description[:160])}">{canonical}<meta property="og:title" content="{e(title)}"><meta property="og:description" content="{e(description[:160])}"><meta property="og:type" content="website">'+(f'<meta property="og:url" content="{e(base+path)}">' if base else "")

def dashboard_meta(base,date=None):
    title=("Foodawg Security Intelligence | CVE & DevOps Monitoring" if date is None else f"Security Intelligence Archive — {date} | Foodawg")
    desc=("Severe and exploited CVEs, NVD API health, Microsoft Defender hunting queries and DevOps developments." if date is None else f"Foodawg security intelligence snapshot for {date}: public CVEs, NVD health, Defender hunting and DevOps briefing.")
    return meta(title,desc,base,f"archive/{date}/" if date else "")

def collect(current,captures):
    """Deduplicate identical snapshots while preserving every actual capture date."""
    cves=defaultdict(dict); reports={}
    def add_variant(target,key,value,obs):
        if key not in target: target[key]={"value":value,"observations":[]}
        target[key]["observations"].append(obs)
    def fingerprint(value):return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode()).hexdigest()[:20]
    for date, p in [(None,current)]+list(captures):
        state=p["state"]
        if date is not None and not DATE.fullmatch(date):raise ValueError("Invalid archive date")
        ref=state.get("cve_refresh",{})
        obs={"date":date,"captured":p["built"],"observed":ref.get("observed"),"status":ref.get("state","Unknown")}
        for r in state.get("cves",[]):
            i=r.get("id","")
            if not ID.fullmatch(i):continue
            add_variant(cves[i],fingerprint(r),r,obs)
        brief=p.get("brief",{})
        for item in brief.get("items",[]):
            value={"kind":"DevOps briefing","title":item["product"],"text":" | ".join([item.get("change",""),item.get("impact",""),item.get("action","")]),"report_date":brief.get("date",""),"published":brief.get("date",""),"category":item.get("category","")}
            add_variant(reports,fingerprint(value),value,{"date":date,"captured":p["built"]})
        for item in state.get("releases",{}).get("items",[]):
            value={"kind":"Upstream release","title":item["repo"]+" "+item["tag"],"text":item.get("summary","") or "No source summary supplied.","report_date":item.get("date",""),"published":item.get("date",""),"category":"Prerelease" if item.get("preview") else "Stable"}
            add_variant(reports,fingerprint(value),value,{"date":date,"captured":p["built"]})
    return cves,reports

def date_label(o):return o["date"] or "Current"
def report_link(o):return ("../archive/"+o["date"]+"/index.html" if o["date"] else "../index.html")+"#devops"
def record_link(i,key=None):return "../cve/"+i+"/index.html"+("#version-"+key if key else "")

def index_records(cves,reports):
    out=[]
    for i,variants in sorted(cves.items()):
        for key,v in variants.items():
            r=v["value"]
            out.append({"type":"CVE","title":i+" — "+(r.get("product") or "See vendor advisory"),"text":(r.get("description") or "")+"\nRecommended action: "+(r.get("action") or ""),
                        "severity":r.get("severity","Unknown"),"score":r.get("score"),"kev":bool(r.get("kev")),"dates":[date_label(o) for o in v["observations"]],"observed":[o.get("observed") for o in v["observations"] if o.get("observed")],"status":[o["status"] for o in v["observations"]],"url":record_link(i,key)})
    for v in reports.values():
        r=v["value"];obs=v["observations"]
        out.append({"type":r["kind"],"title":r["title"],"text":r["text"],"dates":[date_label(o) for o in obs],"observed":[r["report_date"]],"category":r["category"],"captures":[{"date":date_label(o),"url":report_link(o)} for o in obs],"url":report_link(obs[0])})
    return out

def shell(title,description,base,path,body,depth=1,script="",data=""):
    prefix="../"*depth
    script_hash=(" 'sha256-"+base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()+"'") if script else ""
    csp="default-src 'none'; script-src"+(script_hash or " 'none'")+"; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; object-src 'none'"
    return f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="{e(csp)}">{meta(title,description,base,path)}<link rel="stylesheet" href="{prefix}assets/dashboard.css"></head><body><header><div class="brand"><img class="brand-logo" src="{prefix}assets/foodawg-logo.png" alt="Foodawg logo"><div><strong>SECURITY MONITORING</strong><small>PLATFORM ENGINEERING</small></div></div><nav><a href="{prefix}index.html">Dashboard</a><a href="{prefix}search/index.html">Search history</a><a href="{prefix}cve/index.html">CVE catalogue</a></nav></header><main>{body}<footer>Public security intelligence · Tenant exposure is unknown. Historical entries are retained observations, not proof of current vulnerability.</footer></main>'+ (f'<script type="application/json" id="search-data">{data}</script><script>{script}</script>' if script else "")+'</body></html>'

def details(i,variants,base):
    entries=list(variants.items());latest=entries[0][1];r=latest["value"]; product=r.get("product") or "Public vulnerability record"
    body=f'<div class="hero"><div><p class="eyebrow">PUBLIC CVE INTELLIGENCE</p><h1>{e(i)}</h1><p class="subtitle">{e(product)}</p></div></div>'
    body+='<p class="notice">Latest available retained record below. An archived or failed-refresh record is not a new verification or proof of tenant exposure.</p>'
    for key,v in entries:
        x=v["value"];obs=v["observations"];o=obs[0]
        body+=f'<section id="version-{key}"><div class="sectionhead"><div><h2>{e(x.get("severity"))} · CVSS {e(x.get("score"))}</h2><p class="muted">{e(o["status"])} · Source observation {e(stamp(o.get("observed")))}</p></div></div><h3>Affected product / advisory scope</h3><p>{e(x.get("product"))}</p><h3>Vulnerability summary</h3><p>{e(x.get("description"))}</p><h3>Recommended action</h3><p>{e(x.get("action"))}</p><h3>Exploitation evidence</h3><p>CISA KEV: {e("Listed" if x.get("kev") else "Not confirmed in snapshot")}. Added: {e(x.get("kev_added"))} · Due: {e(x.get("kev_due"))} · Ransomware use: {e(x.get("ransomware"))}</p><p>Published: {e(stamp(x.get("published")))} · Modified: {e(stamp(x.get("modified")))}</p>'
        if x.get("metrics"):
            body+='<h3>Published scores and vectors</h3><ul>'+''.join(f'<li>{e(m.get("score"))} · CVSS {e(m.get("version"))} · {e(m.get("source"))} · {e(m.get("vector"))}</li>' for m in x["metrics"])+'</ul>'
        body+='<h3>Included in these captures</h3><ul>'+''.join(f'<li><a href="../../'+(f'archive/{o["date"]}/index.html' if o["date"] else 'index.html')+f'#vulnerabilities">{e(date_label(o))}</a> — {e(stamp(o["captured"],True))} · {e(o["status"])} · source {e(stamp(o.get("observed")))}</li>' for o in obs)+'</ul><h3>Source references</h3><p>'+source("NVD record",x.get("url"))+" · "+source("Vendor advisory",x.get("vendor_url"))+"</p></section>"
    return shell(f"{i} — {product} | Foodawg",f"{i}: {r.get('severity','Unknown')} severity. {r.get('description','')}",base,f"cve/{i}/",body,2)

def sitemap(dist,base,paths):
    robots="User-agent: *\nAllow: /\n"
    if not base:
        (dist/"robots.txt").write_text(robots);return
    ns="http://www.sitemaps.org/schemas/sitemap/0.9"
    ET.register_namespace("",ns)
    def xml(name,tag,items):
        root=ET.Element("{"+ns+"}"+tag)
        for group,url in items:
            n=ET.SubElement(root,"{"+ns+"}"+group)
            ET.SubElement(n,"{"+ns+"}loc").text=url
        ET.ElementTree(root).write(dist/name,encoding="utf-8",xml_declaration=True)
    urls=[base+p for p in paths]
    if len(urls)<=10000:xml("sitemap.xml","urlset",[("url",u) for u in urls])
    else:
        maps=[]
        for i in range(0,len(urls),10000):
            name=f"sitemap-{i//10000+1}.xml"
            xml(name,"urlset",[("url",u) for u in urls[i:i+10000]]);maps.append(("sitemap",base+name))
        xml("sitemap.xml","sitemapindex",maps)
    (dist/"robots.txt").write_text(robots+"Sitemap: "+base+"sitemap.xml\n")

def generate(dist,current,captures,base):
    cves,reports=collect(current,captures)
    records=index_records(cves,reports)
    for folder in ("cve","search"):
        if (dist/folder).exists():shutil.rmtree(dist/folder)
        (dist/folder).mkdir()
    for path in dist.glob("sitemap*.xml"):path.unlink()
    assets=dist/"assets";assets.mkdir(exist_ok=True)
    for file in ("dashboard.css","assets/foodawg-logo.png"):
        shutil.copyfile(ROOT/"site"/file,assets/Path(file).name)
    for i,variants in cves.items():
        p=dist/"cve"/i;p.mkdir()
        (p/"index.html").write_text(details(i,variants,base),encoding="utf-8")
    catalogue='<h1>CVE catalogue</h1><p class="subtitle">Unique identifiers from the current snapshot and retained daily reports.</p><section><ul class="catalogue">'
    catalogue+=''.join(f'<li><a href="{i}/index.html">{i}</a> — {e(next(iter(v.values()))["value"].get("product"))}</li>' for i,v in sorted(cves.items()))+"</ul></section>"
    (dist/"cve/index.html").write_text(shell("CVE catalogue | Foodawg","Browse retained public vulnerability records with severity, advisories and recommended actions.",base,"cve/",catalogue),encoding="utf-8")
    dates="".join(f'<li><a href="../archive/{date}/index.html">{date}</a></li>' for date,_ in captures)
    body=f'<h1>Search security intelligence</h1><p class="subtitle">{len(cves)} unique CVEs · {len(records)} distinct indexed records · {len(captures)} retained archive days. Search descriptions, products, dates, remediation and DevOps reports.</p><section><div id="search-controls" hidden><div class="controls"><label>Search all reports<input id="query" type="search" placeholder="CVE, Terraform, Kubernetes, date…"></label><label>Content type<select id="type"><option value="">All reports</option><option>CVE</option><option>DevOps briefing</option><option>Upstream release</option></select></label><label>Severity (CVEs)<select id="severity"><option value="">All severities</option><option>Critical</option><option>High</option><option value="Other">Below High</option><option>Unknown</option></select></label></div><p id="count" role="status"></p><div id="matches"></div><div class="pagination"><button id="prev">Previous</button><button id="next">Next</button></div></div><noscript><p>Enable JavaScript for searchable results. The catalogue and archived reports below remain available.</p></noscript><h2>Browse without search</h2><ul><li><a href="../cve/index.html">All retained CVE identifiers</a></li><li><a href="../index.html#devops">Current DevOps briefing</a></li>{dates}</ul></section>'
    encoded=json.dumps(records,ensure_ascii=False,separators=(",",":")).replace("&","\\u0026").replace("<","\\u003c").replace(">","\\u003e")
    (dist/"search/index.json").write_text(encoded,encoding="utf-8")
    (dist/"search/index.html").write_text(shell("Search CVEs and DevOps reports | Foodawg","Search public CVE intelligence and DevOps updates across the current dashboard and retained archive days.",base,"search/",body,script=(ROOT/"site/search.js").read_text(),data=encoded),encoding="utf-8")
    sitemap(dist,base,["","cve/","search/"]+[f"archive/{date}/" for date,_ in captures]+[f"cve/{i}/" for i in sorted(cves)])
    return len(cves),len(records)
