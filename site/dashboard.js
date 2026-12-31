"use strict";
// Data is already rendered in the HTML. JS enhances it without replacing the report.
const D=JSON.parse(document.getElementById("data").textContent), $=id=>document.getElementById(id);
const state=D.state, records=state.cves||[], rows=Array.from(document.querySelectorAll("tr[data-record]"));
const uk=t=>new Intl.DateTimeFormat("en-GB",{timeZone:"Europe/London",day:"2-digit",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit",second:"2-digit",timeZoneName:"short"}).format(new Date(t));
function clock(){$("clock").textContent=uk(Date.now())}
clock();setInterval(clock,1000);
if(!D.archive.selected && state.cve_refresh?.observed && Date.now()-Date.parse(state.cve_refresh.observed)>36*3600000) $("freshness").append(" · Snapshot older than 36 hours");
const archive=D.archive||{}, menu=$("archive-select");
if(archive.entries?.length){
 for(const e of archive.entries){const o=document.createElement("option");o.value=e.date;o.textContent=e.date;menu.append(o)}
 menu.value=archive.selected||"current";
 $("archive-picker").hidden=false;
 menu.onchange=()=>{const v=menu.value;if(v==="current"){if(archive.selected)location.assign("../../index.html");return}if(/^\d{4}-\d{2}-\d{2}$/.test(v))location.assign((archive.selected?"../":"archive/")+v+"/index.html")};
}
let page=0, matched=rows, size=20;
function filter(reset=false){
 if(reset) page=0;
 const q=$("search").value.toLowerCase(), sev=$("severity").value, kev=$("kev").value;
 matched=rows.filter(r=>(!q||r.textContent.toLowerCase().includes(q))&&(!sev||r.dataset.severity===sev)&&(!kev||r.dataset.kev===kev));
 const pages=Math.max(1,Math.ceil(matched.length/size));page=Math.max(0,Math.min(page,pages-1));
 const show=new Set(matched.slice(page*size,(page+1)*size));
 rows.forEach(r=>r.hidden=!show.has(r));
 $("results").textContent=matched.length+" matching CVEs · Page "+(page+1)+" of "+pages;
 $("prev").disabled=page===0;$("next").disabled=page>=pages-1;
}
for(const id of ["search","severity","kev"]) $(id).addEventListener("input",()=>filter(true));
$("prev").onclick=()=>{page--;filter()};$("next").onclick=()=>{page++;filter()};
$("export").onclick=()=>{
 const blob=new Blob([JSON.stringify({snapshot:state.cve_refresh,records:matched.map(r=>records[Number(r.dataset.record)])},null,2)],{type:"application/json"});
 const u=URL.createObjectURL(blob), a=document.createElement("a");a.href=u;a.download="public-cve-filtered.json";a.click();setTimeout(()=>URL.revokeObjectURL(u),500)
};
for(const b of document.querySelectorAll(".copy-query")){b.hidden=false;b.onclick=async()=>{const pre=b.parentElement.querySelector("pre");try{await navigator.clipboard.writeText(pre.textContent);b.textContent="Copied"}catch{const sel=getSelection(),range=document.createRange();range.selectNodeContents(pre);sel.removeAllRanges();sel.addRange(range);b.textContent="Selected — copy manually"}}}
for(const id of ["filters","prev","next","export"])$(id).hidden=false;
filter();
