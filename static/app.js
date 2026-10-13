const CSRF=document.body.dataset.csrf, $=id=>document.getElementById(id);
const brl=v=>v.toLocaleString("pt-BR",{style:"currency",currency:"BRL"});
const iso=d=>`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,"0")}-${String(d.getDate()).padStart(2,"0")}`;
const parseD=s=>{const[y,m,d]=s.split("-").map(Number);return new Date(y,m-1,d)};
const addDays=(d,n)=>{const x=new Date(d);x.setDate(x.getDate()+n);return x};
const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const lucro=r=>r.valor-r.custos, valido=r=>r.status!=="Cancelado";
let dados=[], c1, c2;
$("ref").value=iso(new Date()); $("ini").value=$("ref").value; $("fim").value=$("ref").value;

function faixa(){
  const m=$("modo").value, r=parseD($("ref").value);
  if(m==="dia") return [r,r];
  if(m==="semana"){const s=addDays(r,-((r.getDay()+6)%7));return [s,addDays(s,6)]}
  if(m==="mes") return [new Date(r.getFullYear(),r.getMonth(),1),new Date(r.getFullYear(),r.getMonth()+1,0)];
  if(m==="ano") return [new Date(r.getFullYear(),0,1),new Date(r.getFullYear(),11,31)];
  return [parseD($("ini").value),parseD($("fim").value)];
}
function anterior([a,b]){
  const m=$("modo").value;
  if(m==="mes") return [new Date(a.getFullYear(),a.getMonth()-1,1),new Date(a.getFullYear(),a.getMonth(),0)];
  if(m==="ano") return [new Date(a.getFullYear()-1,0,1),new Date(a.getFullYear()-1,11,31)];
  const n=Math.round((b-a)/864e5)+1; return [addDays(a,-n),addDays(a,-1)];
}
async function api(url,opt={}){
  opt.headers={"Content-Type":"application/json","X-CSRF-Token":CSRF,...(opt.headers||{})};
  const r=await fetch(url,opt); if(r.status===401){location="/login";return}
  if(!r.ok) throw new Error((await r.json().catch(()=>({}))).error||"Erro");
  return r.json();
}
const busca=([a,b])=>api(`/api/fretes?inicio=${iso(a)}&fim=${iso(b)}`);
const soma=(l,f)=>l.filter(valido).reduce((s,r)=>s+f(r),0);

async function carregar(){
  const m=$("modo").value;
  $("refWrap").hidden=m==="custom"; $("iniWrap").hidden=$("fimWrap").hidden=m!=="custom";
  const f=faixa(), p=anterior(f);
  if(f[0]>f[1]) return;
  $("rotulo").textContent=`${f[0].toLocaleDateString("pt-BR")} a ${f[1].toLocaleDateString("pt-BR")}`;
  const ref=m==="custom"?f[0]:parseD($("ref").value);
  const mesF=[new Date(ref.getFullYear(),ref.getMonth(),1),new Date(ref.getFullYear(),ref.getMonth()+1,0)];
  const [atual,ant,mes]=await Promise.all([busca(f),busca(p),busca(mesF)]);
  dados=atual;
  const conc=mes.filter(r=>r.status==="Concluído");
const nMud=conc.filter(r=>r.tipo==="Mudança").length;
const nFre=conc.filter(r=>r.tipo==="Frete").length;
$("kMes").textContent=nMud+nFre;
$("kDet").textContent=`${nMud} mudança(s) · ${nFre} frete(s)`;
  $("kMesRot").textContent=ref.toLocaleDateString("pt-BR",{month:"long",year:"numeric"});
  const fat=soma(atual,r=>r.valor), cus=soma(atual,r=>r.custos);
  $("kFat").textContent=brl(fat); $("kCus").textContent=brl(cus);
  $("kLuc").textContent=brl(fat-cus); $("kLuc").className=fat-cus>=0?"pos":"neg";
  graficos(atual,ant,f,fat,cus,soma(ant,r=>r.valor),soma(ant,r=>r.custos));
  tabela();
}
function graficos(atual,ant,[a,b],fat,cus,fatA,cusA){
  const dias=Math.round((b-a)/864e5)+1, porMes=dias>62, g={};
  atual.filter(valido).forEach(r=>{const k=porMes?r.data.slice(0,7):r.data;
    g[k]=g[k]||[0,0]; g[k][0]+=r.valor; g[k][1]+=lucro(r)});
  const ks=Object.keys(g).sort();
  const lab=ks.map(k=>porMes?k.split("-").reverse().join("/"):k.split("-").reverse().slice(0,2).join("/"));
  const mk=(el,old,labels,ds)=>{old&&old.destroy();return new Chart($(el),{type:"bar",
    data:{labels,datasets:ds},options:{responsive:true,plugins:{tooltip:{callbacks:{label:c=>`${c.dataset.label}: ${brl(c.parsed.y)}`}}},
    scales:{y:{beginAtZero:true,ticks:{callback:v=>brl(v)}}}}})};
  c1=mk("c1",c1,lab,[{label:"Faturamento",data:ks.map(k=>g[k][0]),backgroundColor:"#2563eb"},
    {label:"Lucro",data:ks.map(k=>g[k][1]),backgroundColor:"#16a34a"}]);
  c2=mk("c2",c2,["Anterior","Atual"],[{label:"Faturamento",data:[fatA,fat],backgroundColor:"#2563eb"},
    {label:"Lucro",data:[fatA-cusA,fat-cus],backgroundColor:"#16a34a"}]);
}
function tabela(){
  $("vazio").hidden=dados.length>0;
  $("tb").innerHTML=dados.map(r=>{const l=lucro(r);return `<tr>
  <td data-label="Data">${r.data.split("-").reverse().join("/")}</td>
  <td data-label="Tipo">${esc(r.tipo)}</td>
  <td data-label="Cliente">${esc(r.cliente)}</td>
  <td data-label="Trajeto">${esc(r.origem)} → ${esc(r.destino)}</td>
  <td data-label="Cobrado" class="num">${brl(r.valor)}</td>
  <td data-label="Custos" class="num">${brl(r.custos)}</td>
  <td data-label="Lucro" class="num ${l>=0?"pos":"neg"}">${brl(l)}</td>
  <td data-label="Status"><span class="tag ${esc(r.status)}">${esc(r.status)}</span></td>
  <td class="acoes"><button class="btn" data-e="${r.id}">Editar</button> <button class="btn danger" data-d="${r.id}">Excluir</button></td></tr>`}).join("");
}

function abrir(r){
  const f=$("f"); f.reset(); $("dt").textContent=r?"Editar registro":"Novo registro";
  f.id.value=r?r.id:""; f.data.value=r?r.data:iso(new Date());
  if(r) for(const k of ["tipo","cliente","origem","destino","valor","custos","status","observacoes"]) f[k].value=r[k]??"";
  $("dlg").showModal();
}
$("novo").onclick=()=>abrir();
$("cancel").onclick=()=>$("dlg").close();
$("f").onsubmit=async e=>{e.preventDefault();
  const o=Object.fromEntries(new FormData(e.target)), id=o.id; delete o.id;
  try{await api(id?`/api/fretes/${id}`:"/api/fretes",{method:id?"PUT":"POST",body:JSON.stringify(o)});
    $("dlg").close(); carregar()}catch(x){alert(x.message)}};
$("tb").onclick=async e=>{const t=e.target;
  if(t.dataset.e) abrir(dados.find(r=>r.id==t.dataset.e));
  if(t.dataset.d&&confirm("Excluir este registro?")){await api(`/api/fretes/${t.dataset.d}`,{method:"DELETE"});carregar()}};
["modo","ref","ini","fim"].forEach(i=>$(i).onchange=carregar);
carregar();
