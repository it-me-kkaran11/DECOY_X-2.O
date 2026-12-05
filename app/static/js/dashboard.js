const $=id=>document.getElementById(id);
// All attacker-controlled data goes in with textContent, never innerHTML.
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e}
const COL={Critical:'#ff4d6a',High:'#ff9a3d',Medium:'#f2cf4b',Low:'#4fa8d8'};
const MUT=getComputedStyle(document.documentElement).getPropertyValue('--mut')||'#8196ab';
Chart.defaults.color=MUT;Chart.defaults.borderColor='rgba(127,150,175,.15)';Chart.defaults.font.family="Segoe UI,system-ui,sans-serif";
let ROLE='analyst';
async function api(u,o={}){const r=await fetch(u,{...o,headers:{'Content-Type':'application/json','X-Requested-With':'decoyx',...(o.headers||{})}});
 if(r.status===401){location='/login';return}const j=await r.json().catch(()=>({}));if(!r.ok&&j.error)alert(j.error);return j}
const post=(u,b)=>api(u,{method:'POST',body:JSON.stringify(b||{})});
function tbl(body,rows){body.replaceChildren();rows.forEach(cells=>{const tr=el('tr');cells.forEach(c=>{const td=el('td');c instanceof Node?td.append(c):td.textContent=c;tr.append(td)});body.append(tr)})}
function btn(t,fn,cls){const b=el('button',cls||'ghost',t);b.onclick=fn;return b}

$('nav').onclick=e=>{const t=e.target.dataset.t;if(!t)return;document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b===e.target));
 document.querySelectorAll('.tab').forEach(x=>x.classList.toggle('on',x.id==='t-'+t));refresh()};

/* ---------- Attack wavelength: an oscilloscope-style canvas driven by real score history ---------- */
const waveCv=$('waveCanvas'),waveCx=waveCv.getContext('2d');
let waveData=[],waveT=0;
function sizeCanvas(cv){const r=cv.getBoundingClientRect(),dpr=window.devicePixelRatio||1;cv.width=Math.max(1,r.width*dpr);cv.height=Math.max(1,r.height*dpr);return dpr}
function drawWave(){
 const dpr=sizeCanvas(waveCv),w=waveCv.width,h=waveCv.height;waveCx.clearRect(0,0,w,h);
 waveCx.strokeStyle='rgba(127,150,175,.15)';waveCx.lineWidth=1;
 for(let i=1;i<4;i++){const y=h*i/4;waveCx.beginPath();waveCx.moveTo(0,y);waveCx.lineTo(w,y);waveCx.stroke()}
 if(!waveData.length){waveCx.fillStyle=MUT;waveCx.font=(12*dpr)+'px monospace';waveCx.fillText('awaiting signal...',10*dpr,h/2);return}
 const n=waveData.length,step=w/Math.max(1,n-1);
 waveCx.beginPath();
 waveData.forEach((p,i)=>{const x=i*step,amp=(p.score/100)*(h*0.42),jitter=Math.sin(waveT/3+i*1.7)*amp*0.18,y=h/2-amp-jitter;i?waveCx.lineTo(x,y):waveCx.moveTo(x,y)});
 const last=waveData[waveData.length-1];
 waveCx.strokeStyle=COL[last.severity]||'#4fd1a1';waveCx.lineWidth=2*dpr;waveCx.shadowBlur=8;waveCx.shadowColor=waveCx.strokeStyle;waveCx.stroke();waveCx.shadowBlur=0;
 waveCx.beginPath();
 waveData.forEach((p,i)=>{const x=i*step,amp=(p.score/100)*(h*0.42),jitter=Math.sin(waveT/3+i*1.7)*amp*0.18,y=h/2+amp+jitter;i?waveCx.lineTo(x,y):waveCx.moveTo(x,y)});
 waveCx.strokeStyle='rgba(124,92,255,.55)';waveCx.lineWidth=1.3*dpr;waveCx.stroke();
 const lx=(n-1)*step,ly=h/2-(last.score/100)*(h*0.42);
 waveCx.beginPath();waveCx.arc(lx,ly,3*dpr,0,7);waveCx.fillStyle=waveCx.strokeStyle='#fff';waveCx.fill();
}
function animWave(){waveT++;drawWave();requestAnimationFrame(animWave)}
requestAnimationFrame(animWave);
window.addEventListener('resize',drawWave);

/* ---------- Chart.js panels ---------- */
function mkLine(id){return new Chart($(id),{type:'line',data:{labels:[],datasets:[
 {label:'events',data:[],borderColor:'#4fa8d8',backgroundColor:'rgba(79,168,216,.15)',tension:.35,fill:true,pointRadius:0},
 {label:'avg score',data:[],borderColor:'#ff9a3d',backgroundColor:'rgba(255,154,61,.1)',tension:.35,fill:false,pointRadius:0,yAxisID:'y1'}]},
 options:{animation:false,maintainAspectRatio:false,interaction:{mode:'index',intersect:false},
  scales:{y:{beginAtZero:true,ticks:{precision:0}},y1:{position:'right',beginAtZero:true,max:100,grid:{drawOnChartArea:false}},x:{grid:{display:false}}},
  plugins:{legend:{display:true,labels:{boxWidth:10}}}}})}
const tlChart=mkLine('tlChart');
const sevChart=new Chart($('sevChart'),{type:'doughnut',data:{labels:['Critical','High','Medium','Low'],
 datasets:[{data:[0,0,0,0],backgroundColor:[COL.Critical,COL.High,COL.Medium,COL.Low],borderWidth:0}]},
 options:{maintainAspectRatio:false,plugins:{legend:{position:'bottom',labels:{boxWidth:10,padding:8}}},cutout:'62%'}});
const profChart=new Chart($('profChart'),{type:'bar',data:{labels:['Bot','Script Kiddie','Operator','Other'],
 datasets:[{data:[0,0,0,0],backgroundColor:['#4fa8d8','#f2cf4b','#ff4d6a','#8196ab'],borderRadius:4}]},
 options:{maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{y:{beginAtZero:true,ticks:{precision:0}},x:{grid:{display:false}}}}});
const topChart=new Chart($('topChart'),{type:'bar',indexAxis:'y',data:{labels:[],datasets:[{data:[],backgroundColor:'#7c5cff',borderRadius:4}]},
 options:{maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{beginAtZero:true,ticks:{precision:0}}}}});

function updateCharts(m){
 waveData=m.wave;$('waveTag').textContent=m.wave.length?('live • '+m.wave.length+' pts'):'idle';
 tlChart.data.labels=m.timeseries.map(t=>t.minute);
 tlChart.data.datasets[0].data=m.timeseries.map(t=>t.events);
 tlChart.data.datasets[1].data=m.timeseries.map(t=>t.avg_score);
 tlChart.update('none');
 const f=m.funnel;sevChart.data.datasets[0].data=[f.Critical,f.High,f.Medium,f.Low];sevChart.update('none');
 const p=m.profiles;profChart.data.datasets[0].data=[p['Automated Bot']||0,p['Script Kiddie']||0,p['Targeted Human Operator']||0,(p['Unclassified']||0)+(p['Insufficient data']||0)];profChart.update('none');
}
function updateTopChart(top){topChart.data.labels=top.map(t=>t.source);topChart.data.datasets[0].data=top.map(t=>t.n);topChart.update('none')}

async function refresh(){
 const [ev,st,rc,mt]=await Promise.all([api('/api/events?limit=60'),api('/api/stats'),api('/api/recommendations'),api('/api/metrics')]);
 if(!ev)return;renderKpis(st);renderFeed(ev);updateTopChart(st.top_sources);if(mt)updateCharts(mt);renderRecs(rc);
 if($('t-tokens').classList.contains('on'))loadTokens();
 if($('t-identity').classList.contains('on'))loadHoney();
 if($('t-fleet').classList.contains('on'))loadFleet();
}
function renderKpis(s){const k=$('kpis');k.replaceChildren();
 [['Events',s.total,'#4fa8d8'],['Critical',s.severity.Critical,'#ff4d6a'],['High',s.severity.High,'#ff9a3d'],['Canary and honey hits',s.canary_hits,'#4fd1a1']].forEach(([l,v,c])=>{const d=el('div','kpi');const i=el('i');i.style.background=c;d.append(i,el('b','',v),el('span','',l));k.append(d)})}
function renderFeed(list){const b=$('feed');b.replaceChildren();$('feedEmpty').style.display=list.length?'none':'block';
 list.forEach(e=>{const tr=el('tr','row');tr.tabIndex=0;[e.ts.slice(11,19),e.source,e.asset,e.event_type.replace('_',' '),e.score].forEach(t=>tr.append(el('td','',t)));
  const td=el('td');td.append(el('span','sev '+e.severity,e.severity));tr.append(td);tr.onclick=()=>openDetail(e.id);tr.onkeydown=k=>{if(k.key==='Enter')openDetail(e.id)};b.append(tr)})}
function renderRecs(list){const box=$('recs');box.replaceChildren();if(!list.length){box.append(el('div','empty','Nothing to review. Sources scoring 65 or higher appear here.'));return}
 list.forEach(r=>{const d=el('div','rec');d.append(el('b','',r.source+'  ('+r.status+')'),el('div','mut',r.reason),el('pre','',r.ufw+'\n'+r.iptables));
  if(r.status==='pending'&&ROLE==='admin'){const a=el('div','acts');a.append(btn('Approve rule',async()=>{await post('/api/recommendations/'+r.id+'/review',{decision:'approve'});refresh()},''),
   btn('Reject',async()=>{await post('/api/recommendations/'+r.id+'/review',{decision:'reject'});refresh()}),el('span','mut','Approving does not change any firewall.'));d.append(a)}
  box.append(d)})}
async function openDetail(id){
 const e=await api('/api/events/'+id);const sess=await api('/api/sessions/'+encodeURIComponent(e.source));const p=$('detail');p.replaceChildren(el('h2','','Incident detail'));
 const head=el('div');head.append(el('span','sev '+e.severity,e.severity+' '+e.score),el('span','mut','  '+e.asset+' from '+e.source+' at '+e.ts));p.append(head);
 if(e.canary_id)p.append(el('div','','Canary ID: '+e.canary_id));
 const g=el('div','grid2'),pr=el('div','profile'),it=el('div','profile');
 pr.append(el('b','','Attacker profile: '+e.profile.label+(e.profile.confidence?' ('+Math.round(e.profile.confidence*100)+'% confidence)':'')));e.profile.evidence.forEach(x=>pr.append(el('div','mut','• '+x)));
 it.append(el('b','','Threat intel'));
 if(!e.intel)it.append(el('div','mut','No enrichment (private address or no API keys set).'));else{const i=e.intel;
  [['Country',i.country],['ISP / org',i.isp||i.org],['ASN',i.asn],['Reputation (AbuseIPDB)',i.abuse_score!=null?i.abuse_score+'%':null],['VirusTotal malicious',i.vt_malicious],['Open ports',(i.ports||[]).join(', ')]].forEach(([k,v])=>{if(v)it.append(el('div','',k+': '+v))});
  if(i.demo)it.append(el('div','mut','Sample data for the demo address.'))}
 g.append(pr,it);p.append(g,el('h2','','Why this score'));e.factors.forEach(f=>p.append(el('div','','+'+f.points+'  '+f.label)));
 p.append(el('h2','','Raw details'),el('pre','',JSON.stringify(e.details,null,2)),el('h2','','Investigation history'));
 e.history.forEach(h=>p.append(el('div','mut',h.ts.slice(11,19)+'  '+h.action+'  '+(h.note||'')+(h.actor&&h.actor!=='system'?'  by '+h.actor:''))));
 p.append(el('h2','','Session replay ('+sess.length+' events from this source)'));const box=el('div');p.append(box);
 const draw=n=>{box.replaceChildren();sess.slice(0,n).forEach((s,i)=>{const d=el('div','step'+(i===n-1?' cur':''));d.append(el('b','',s.ts.slice(11,19)+'  '+s.event_type.replace('_',' ')+'  '),el('span','mut',Object.values(s.details).join(' | ')));box.append(d)})};
 draw(sess.length);p.append(btn('Replay session',()=>{let n=0;const t=setInterval(()=>{draw(++n);if(n>=sess.length)clearInterval(t)},700)}));p.scrollIntoView({behavior:'smooth',block:'nearest'})}

async function loadTokens(){const t=await api('/api/tokens');tbl($('tokrows'),t.map(x=>[x.label,x.kind,x.hits,x.last_hit?x.last_hit.slice(0,19).replace('T',' '):'never',
 (()=>{const d=el('div','acts');d.append(btn(x.kind==='web'||x.kind==='apikey'?'Show':'Download',async()=>{if(x.kind==='web'||x.kind==='apikey'){prompt('Copy this value',x.value)}else location='/api/tokens/'+x.id+'/download'}),
  ...(ROLE==='admin'?[btn('Delete',async()=>{if(confirm('Delete token?')){await api('/api/tokens/'+x.id,{method:'DELETE'});loadTokens()}})]:[]));return d})()]))}
$('tmake').onclick=async()=>{if(!$('tl2').value.trim())return;await post('/api/tokens',{kind:$('tk').value,label:$('tl2').value});$('tl2').value='';loadTokens()};
async function loadHoney(){const h=await api('/api/honeyusers');tbl($('hrows'),h.map(x=>[x.username,x.note||'',ROLE==='admin'?btn('Remove',async()=>{await api('/api/honeyusers/'+x.id,{method:'DELETE'});loadHoney()}):'']))}
$('hadd').onclick=async()=>{await post('/api/honeyusers',{username:$('hu').value,note:$('hn').value});$('hu').value=$('hn').value='';loadHoney()};
async function loadFleet(){const [d,i]=await Promise.all([api('/api/decoys'),api('/api/integrations')]);
 $('backend').textContent='Backend: '+i.lifecycle_backend+(i.lifecycle_backend==='noop'?' (records the rebuild only; set LIFECYCLE_BACKEND=docker to act)':'');
 tbl($('drows'),d.map(x=>[x.id,x.status,x.seed,x.ip||'auto',x.created_ts.slice(0,19).replace('T',' '),x.reason||'']));
 const box=$('integ');box.replaceChildren();Object.entries(i).filter(([k])=>k!=='lifecycle_backend').forEach(([k,v])=>box.append(el('span','chip'+(v?' yes':''),k.replace(/_/g,' ')+(v?': on':': off'))))}
$('rebuild').onclick=async()=>{if(confirm('Destroy the current decoy and start a clean one?')){await post('/api/decoys/rebuild');loadFleet()}};

$('sim').onclick=async()=>{$('sim').disabled=true;await post('/api/simulate',{scenario:$('scn').value});setTimeout(()=>$('sim').disabled=false,$('scn').value==='bot'?6000:62000)};
$('out').onclick=async()=>{await post('/api/logout');location='/login'};
function live(on){$('dot').className='dot'+(on?' on':'');$('live').textContent=on?'live':'polling'}
(async()=>{const me=await api('/api/me');if(!me)return;ROLE=me.role;$('who').textContent=me.user+' ('+me.role+')';
 if(ROLE!=='admin')document.querySelectorAll('.admin,#scn').forEach(x=>x.style.display='none');
 if(window.io){const s=io();s.on('connect',()=>live(true));s.on('disconnect',()=>live(false));['new_event','new_recommendation','intel'].forEach(n=>s.on(n,refresh))}else live(false);
 setInterval(refresh,4000);refresh()})();
