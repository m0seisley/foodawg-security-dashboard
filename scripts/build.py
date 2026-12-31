"""Generate self-contained current HTML plus optional daily views."""
import os
import argparse, base64, datetime as dt, hashlib, json, pathlib, re, shutil
from render_static import populate
from seo import base_url, dashboard_meta, generate
from archive import settings, day_for, save_capture, list_captures
ROOT=pathlib.Path(__file__).resolve().parents[1]
def read(rel): return (ROOT/rel).read_text()
def prepare():
    state=json.loads(read(".cache/state.json") if (ROOT/".cache/state.json").exists() else read("content/seed.json"))
    brief=json.loads(read("content/weekly-brief.json"))
    for item in brief["items"]:
        assert all(isinstance(item[k],str) for k in ("category","product","change","impact","action","url"))
        assert item["url"].startswith("https://")
    ids=sorted({r["id"] for r in state["cves"] if re.fullmatch(r"CVE-\d{4}-\d{4,}",r["id"])})
    watch=("let Watchlist = datatable(CveId:string) [\n    "+",\n    ".join('"'+i+'"' for i in ids)+
        "\n];\nDeviceTvmSoftwareVulnerabilities\n| join kind=inner (Watchlist) on CveId\n"
        "| project CveId, DeviceId, DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion, RecommendedSecurityUpdate\n"
        "| order by CveId asc, DeviceName asc") if ids else "// No CVEs in this snapshot. Verify data refresh before attempting a watchlist."
    return {"state":state,"brief":brief,"sources":json.loads(read("content/sources.json")),
          "built":dt.datetime.now(dt.timezone.utc).isoformat(),"queries":{
          "Severe and potentially exploitable device findings":read("queries/severe.kql"),
          "Current public CVE watchlist":watch,"Vulnerability inventory coverage":read("queries/coverage.kql"),
          "Internal aggregate device findings":read("queries/aggregate.kql")}}
def render(payload, entries, retention, zone, date=None, base=''):
    data={**payload,"archive":{"entries":entries,"retention_days":retention,"timezone":str(zone),"selected":date}}
    encoded=json.dumps(data,ensure_ascii=False).replace("&","\\u0026").replace("<","\\u003c").replace(">","\\u003e")
    css=read("site/dashboard.css");js=read("site/dashboard.js")
    def sha(s): return "'sha256-"+base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()+"'"
    csp="default-src 'none'; script-src "+sha(js)+"; style-src "+sha(css)+"; img-src 'self' data:; connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"
    template=read("site/template.html")
    prefix="../../" if date else ""
    template=template.replace("<title>Foodawg | Security Monitoring</title>",dashboard_meta(base,date)).replace("__ROOT__",prefix)
    logo=("../../assets/foodawg-logo.png" if date else "data:image/png;base64,"+base64.b64encode((ROOT/"site/assets/foodawg-logo.png").read_bytes()).decode())
    for marker,value in [("__CSP__",csp),("__CSS__",css),("__JS__",js),("__DATA__",encoded),("__LOGO__",logo)]:
        template=template.replace(marker,value)
    return populate(template,data)
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--archive-dir", type=pathlib.Path,help="Directory for durable daily JSON snapshots")
    parser.add_argument("--site-url",default=os.getenv("SITE_URL",""),help="Public HTTPS site base URL (GitHub Pages workflow supplies it)")
    a=parser.parse_args()
    base=base_url(a.site_url)
    retention,zone=settings(ROOT)
    data=prepare()
    today=day_for(data["built"],zone)
    if a.archive_dir: save_capture(a.archive_dir,data,retention,zone)
    captures=list_captures(a.archive_dir,today,retention,zone)
    entries=[{"date":date,"captured":snapshot["built"],"status":snapshot["state"].get("cve_refresh",{}).get("state","Unknown")} for date,snapshot in captures]
    dist=ROOT/"dist";dist.mkdir(exist_ok=True)
    if (dist/"archive").exists(): shutil.rmtree(dist/"archive")
    (dist/"index.html").write_text(render(data,entries,retention,zone,base=base))
    if captures:
        (dist/"assets").mkdir(exist_ok=True)
        shutil.copyfile(ROOT/"site/assets/foodawg-logo.png",dist/"assets/foodawg-logo.png")
    for date,snapshot in captures:
        folder=dist/"archive"/date;folder.mkdir(parents=True,exist_ok=True)
        (folder/"index.html").write_text(render(snapshot,entries,retention,zone,date,base))
    unique,indexed=generate(dist,data,captures,base)
    print("Generated",unique,"CVE detail pages and",indexed,"search index records")
    (dist/".nojekyll").touch()
    (dist/"staticwebapp.config.json").write_text(json.dumps({"globalHeaders":{"X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Cache-Control":"no-cache"}},indent=2))
    size=sum(p.stat().st_size for p in dist.rglob("*") if p.is_file())
    if size>900_000_000: raise ValueError("Generated site exceeds 900 MB; reduce archive retention")
    print("Built",dist/"index.html","with",len(data["state"]["cves"]),"CVE identifiers and",len(captures),"archive days")
if __name__=="__main__": main()
