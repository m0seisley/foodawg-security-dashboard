import copy, json, pathlib, sys, tempfile, unittest
from html.parser import HTMLParser
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"scripts"))
import seo, build
from archive import settings

class Parser(HTMLParser):
    def __init__(self):super().__init__();self.links=[];self.ids=[];self.meta=[]
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if "id" in a:self.ids.append(a["id"])
        if tag in ("a","link") and "href" in a:self.links.append(a["href"])
        if tag=="meta":self.meta.append(a)

class SeoTests(unittest.TestCase):
    def setUp(self):
        self.current=build.prepare()
        self.old=copy.deepcopy(self.current)
        self.old["built"]="2026-12-29T10:15:00Z"
        self.old["state"]["cves"][0]["description"]="Historic test description for retention validation"
        self.old["brief"]["date"]="2026-12-21"
        self.old["brief"]["items"][0]["change"]="Historic DevOps test briefing"
        self.old["state"]["cves"].append({**self.old["state"]["cves"][0],"id":"CVE-2026-999999","product":"Historic test product","url":"https://nvd.nist.gov/vuln/detail/CVE-2026-999999"})
        self.captures=[("2026-12-29",self.old)]
    def test_base_urls(self):
        self.assertEqual(seo.base_url("https://example.github.io/security"),"https://example.github.io/security/")
        self.assertEqual(seo.base_url("https://security.foodawg.co.uk/"),"https://security.foodawg.co.uk/")
        for u in ["http://example.org","https://example.org/a?x=y","https://example.org/../abc","https://a@b.org"]:
            with self.assertRaises(ValueError):seo.base_url(u)
    def test_historical_search(self):
        cves,reports=seo.collect(self.current,self.captures)
        records=seo.index_records(cves,reports)
        self.assertIn("CVE-2026-999999",cves)
        self.assertTrue(any("Historic test description" in r["text"] and "2026-12-29" in r["dates"] for r in records))
        self.assertTrue(any("Historic DevOps test briefing" in r["text"] and r["url"]=="../archive/2026-12-29/index.html#devops" for r in records))
        record=self.current["state"]["cves"][1]["id"]
        self.assertEqual(len(cves[record]),1)
        self.assertEqual(len(next(iter(cves[record].values()))["observations"]),2)
    def test_generated_links_and_sitemap(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist=pathlib.Path(tmp)
            base=seo.base_url("https://example.github.io/security")
            retention,zone=settings(build.ROOT)
            entries=[{"date":"2026-12-29","captured":self.old["built"]}]
            (dist/"index.html").write_text(build.render(self.current,entries,retention,zone,base=base))
            archive=dist/"archive/2026-12-29";archive.mkdir(parents=True)
            (archive/"index.html").write_text(build.render(self.old,entries,retention,zone,"2026-12-29",base))
            seo.generate(dist,self.current,self.captures,base)
            files=list(dist.rglob("*.html"))
            parsed={}
            for f in files:
                p=Parser();p.feed(f.read_text());parsed[f.resolve()]=p
                self.assertTrue(any(a.get("name")=="description" for a in p.meta))
                self.assertTrue(any(l.startswith(base) for l in p.links))
            for f,p in parsed.items():
                for link in p.links:
                    u=urlsplit(link)
                    if u.scheme or u.netloc:continue
                    target=(f.parent/u.path).resolve() if u.path else f
                    self.assertTrue(target.is_file(),f"{f}: broken {link}")
                    if u.fragment and target in parsed:self.assertIn(u.fragment,parsed[target].ids,f"broken fragment: {link}")
            records=json.loads((dist/"search/index.json").read_text())
            for record in records:
                u=urlsplit(record["url"]);target=(dist/"search"/u.path).resolve()
                self.assertIn(u.fragment,parsed[target].ids)
            urls=[n.text for n in ET.parse(dist/"sitemap.xml").iter("{http://www.sitemaps.org/schemas/sitemap/0.9}loc")]
            self.assertIn(base+"cve/CVE-2026-999999/",urls)
            self.assertIn(base+"archive/2026-12-29/",urls)
            self.assertIn(base+"sitemap.xml",(dist/"robots.txt").read_text())
            seo.generate(dist,self.current,[],base)
            self.assertFalse((dist/"cve/CVE-2026-999999").exists())
            self.assertNotIn("2026-12-29",(dist/"search/index.json").read_text())
    def test_no_invented_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=pathlib.Path(tmp);seo.sitemap(d,"",[""])
            self.assertFalse((d/"sitemap.xml").exists())
