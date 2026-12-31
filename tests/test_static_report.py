import sys, pathlib, unittest, re
from html.parser import HTMLParser
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"scripts"))
import build
from archive import settings

class TextOnly(HTMLParser):
    def __init__(self): super().__init__();self.skip=False;self.text=[];self.ids=[];self.records=0;self.queries=0;self.briefs=0
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag in ("script","style"):self.skip=True
        if a.get("id"):self.ids.append(a["id"])
        if tag=="tr" and "data-record" in a:self.records+=1
        if tag=="details" and a.get("class")=="query":self.queries+=1
        if tag=="article" and a.get("class")=="brief-card":self.briefs+=1
    def handle_endtag(self,tag):
        if tag in ("script","style"):self.skip=False
    def handle_data(self,data):
        if not self.skip:self.text.append(data)

class StaticReportTests(unittest.TestCase):
    def test_content_without_scripts(self):
        data=build.prepare()
        retention,zone=settings(build.ROOT)
        html=build.render(data,[],retention,zone)
        p=TextOnly();p.feed(html);text=" ".join(p.text)
        self.assertEqual(p.records,len(data["state"]["cves"]))
        self.assertEqual(p.briefs,len(data["brief"]["items"]))
        self.assertEqual(p.queries,len(data["queries"]))
        for row in data["state"]["cves"]:self.assertIn(row["id"],text);self.assertIn(row["description"],text)
        for brief in data["brief"]["items"]:self.assertIn(brief["change"],text);self.assertIn(brief["action"],text)
        self.assertIn("DeviceTvmSoftwareVulnerabilities",text)
        self.assertIn("NVD website",text)
        self.assertEqual(len(set(p.ids)),len(p.ids))
        self.assertNotIn("__DATA__",html)
    def test_archive_has_local_links(self):
        data=build.prepare();retention,zone=settings(build.ROOT)
        entries=[{"date":"2026-12-30","captured":"2026-12-30T10:15:00Z"}]
        html=build.render(data,entries,retention,zone)
        self.assertIn('href="archive/2026-12-30/index.html"',html)
        html=build.render(data,entries,retention,zone,"2026-12-30")
        self.assertIn('href="../../index.html"',html)
    def test_escaped_external_text(self):
        d=build.prepare();retention,zone=settings(build.ROOT)
        d["state"]["cves"][0]["description"]='<img src=x onerror=alert(1)>'
        html=build.render(d,[],retention,zone)
        self.assertNotIn('<img src=x onerror=alert(1)>',html)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;',html)
