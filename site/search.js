"use strict";
const all=JSON.parse(document.getElementById("search-data").textContent);
const $=id=>document.getElementById(id);
const make=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n};
let page=0, size=20;
const corpus=all.map(r=>[r.title,r.text,r.type,r.severity,r.category,r.score,r.kev?"CISA KEV listed":"",...r.dates,...(r.observed||[]),...(r.status||[])].join(" ").toLowerCase());
function run(reset=false){
 if(reset)page=0;
 const terms=$("query").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
 const type=$("type").value, severity=$("severity").value;
 const found=all.filter((r,i)=>(!type||r.type===type)&&(!severity||(r.type==="CVE"&&r.severity===severity))&&terms.every(t=>corpus[i].includes(t)));
 const pages=Math.max(1,Math.ceil(found.length/size));page=Math.max(0,Math.min(page,pages-1));
 $("count").textContent=found.length+" results · Page "+(page+1)+" of "+pages;
 $("matches").replaceChildren();
 for(const r of found.slice(page*size,(page+1)*size)){
  const a=make("article");a.className="brief-card result";
  const title=make("h3");const l=make("a",r.title);
  if(/^\.\.\/(?:cve\/CVE-\d{4}-\d{4,}\/index\.html#version-[a-f0-9]{20}|(?:archive\/\d{4}-\d{2}-\d{2}\/)?index\.html#devops)$/.test(r.url))l.href=r.url;
  title.append(l);
  const marker=make("p",r.type+(r.severity?" · "+r.severity:"")+(r.kev?" · KEV listed":""));marker.className="muted";
  const dates=make("small","Captures: "+r.dates.join(", ")+(r.observed?.length?" · Source dates: "+[...new Set(r.observed)].join(", "):""));
  a.append(title,marker,make("p",r.text),dates);
  if(r.captures?.length>1){
   const details=make("details"), list=make("ul");details.append(make("summary","Open specific report date"));
   for(const cap of r.captures){
    const link=make("a",cap.date),li=make("li");
    if(/^\.\.\/(?:archive\/\d{4}-\d{2}-\d{2}\/)?index\.html#devops$/.test(cap.url))link.href=cap.url;
    li.append(link);list.append(li)
   }
   details.append(list);a.append(details)
  }
  $("matches").append(a);
 }
 if(!found.length)$("matches").append(make("p","No matching records. Try another product, CVE identifier or date."));
 $("prev").disabled=page===0;$("next").disabled=page===pages-1;
}
for(const id of ["query","severity","type"])$(id).addEventListener("input",()=>run(true));
$("prev").onclick=()=>{page--;run()};$("next").onclick=()=>{page++;run()};
$("search-controls").hidden=false;run();
