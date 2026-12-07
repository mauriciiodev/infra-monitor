const $=id=>document.getElementById(id);
const desktop=Boolean(window.mini),categories=['Computador','Câmera','Roteador / Access Point','Equipamento de rede','Impressora','Servidor','Dispositivo multimídia','Outro','Não identificado'];
const labels={online:'Online',offline:'Sem resposta',unstable:'Instável',pending:'Aguardando'};
const iconMap={'Computador':'▣','Câmera':'◉','Roteador / Access Point':'⌁','Equipamento de rede':'⌁','Impressora':'▤','Servidor':'▥','Dispositivo multimídia':'▧','Outro':'◇','Não identificado':'?'};
let token='',targets=[],devices=[],networks=[],scanResults=[],refreshing=false,working=false,activeTab='dashboard',hasLoadedNetworks=false;
let viewToken=new URLSearchParams(location.hash.slice(1)).get('view')||'';
if(viewToken)history.replaceState(null,'',location.pathname);
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
function node(parent,tag,value='',cls=''){const e=document.createElement(tag);e.textContent=value;if(cls)e.className=cls;parent.append(e);return e}
function notice(id,message){const e=$(id);e.textContent=message||'';e.hidden=!message}
async function api(path,options={}){
 const r=await fetch(path,{...options,headers:{Authorization:'Bearer '+(desktop?token:viewToken||$('token').value),'Content-Type':'application/json'}});
 if(!r.ok){const e=Error(r.status===409?'Outra operação está em andamento. Tente novamente.':r.status===401?'Acesso não autorizado. Confira o token.':r.status===400?'Dados inválidos ou faixa fora da rede local.':'Falha na solicitação ('+r.status+').');e.status=r.status;throw e}
 return r.json();
}
function effective(t){return t.manualCategory||t.suggestion||'Não identificado'}
function confidence(t){return t.manualCategory?'Definido por você':effective(t)==='Não identificado'?'Sem evidência suficiente':t.confidence==='Alta'?'Confiança alta':t.confidence==='Média'?'Confiança média':'Possível identificação'}
function categoryGroup(s){return ({'Câmera':'Câmeras','Computador':'Computadores','Roteador / Access Point':'Rede / Wi-Fi','Equipamento de rede':'Rede / Wi-Fi','Impressora':'Impressoras','Servidor':'Servidores','Dispositivo multimídia':'Multimídia'})[s]||'Descobertos'}
function categoryName(s,host){return ({'Câmera':'Câmera ','Computador':'PC ','Roteador / Access Point':'Rede ','Equipamento de rede':'Rede ','Impressora':'Impressora '})[s]?({'Câmera':'Câmera ','Computador':'PC ','Roteador / Access Point':'Rede ','Equipamento de rede':'Rede ','Impressora':'Impressora '})[s]+host.split('.').pop():host}
function detailsFor(row,t){
 const detail=document.createElement('details');row.append(detail);node(detail,'summary','Dados técnicos');
 node(detail,'p','IP / host: '+t.host);
 if(t.hostname)node(detail,'p','DNS: '+t.hostname);
 if(t.mac)node(detail,'p','MAC: '+t.mac);
 if(t.vendor)node(detail,'p','Fabricante: '+t.vendor);
 if(t.openPorts?.length)node(detail,'p','Portas observadas: '+t.openPorts.join(', '));
 if(t.protocols?.length)node(detail,'p','Descoberto por: '+t.protocols.join(', '));
 if(t.type)node(detail,'p','Teste de disponibilidade: '+(t.type==='icmp'?'Ping':t.type.toUpperCase()+(t.port?' · porta '+t.port:'')));
 if(t.lastIdentified)node(detail,'p','Última classificação: '+new Date(t.lastIdentified).toLocaleString('pt-BR'));
 if(t.lastResponse)node(detail,'p','Última resposta durante identificação: '+new Date(t.lastResponse).toLocaleString('pt-BR'));
 for(const item of (t.evidence||[]))node(detail,'p',item);
 if(t.manualCategory)node(detail,'p','Tipo automático: '+(t.suggestion||'Não identificado'));
 return detail;
}
function identity(parent,t){
 node(parent,'span',iconMap[effective(t)]||'?','device-icon');
 const col=node(parent,'div');node(col,'div',t.name||t.host,'device-name');node(col,'div',[t.host,t.group].filter(Boolean).join(' · '),'device-sub');
 const info=node(parent,'div','','type-info');node(info,'div',effective(t),'type-label');node(info,'div',confidence(t),'device-sub');
}
function renderSummary(){
 const parent=$('summary');parent.replaceChildren();
 const found=devices.filter(d=>effective(d)!=='Não identificado').length;
 const metrics=[['online','Online',devices.filter(d=>d.status==='online').length],['offline','Sem resposta',devices.filter(d=>d.status==='offline').length],['unstable','Instável',devices.filter(d=>d.status==='unstable').length]];
 if(!$('details').hidden)metrics.push(['','Identificados',found],['','Sem tipo',devices.length-found]);
 for(const [style,label,count] of metrics){const el=node(parent,'div',label,'metric '+style);node(el,'strong',String(count))}
}
function deviceData(){
 const configs=new Map(targets.map(t=>[t.host,t]));
 const list=devices.map(d=>({...d,...(configs.get(d.host)||{}),status:d.status,ms:d.ms}));
 const current=new Set(list.map(d=>d.host));for(const t of targets)if(!current.has(t.host))list.push({...t,status:'pending',ms:null});
 return list;
}
function match(t,q){return [t.name,t.host,t.group,effective(t),t.hostname].filter(Boolean).join(' ').toLowerCase().includes(q.toLowerCase())}
function renderDevices(){
 const parent=$('devices'),q=$('search').value,status=$('statusfilter').value,type=$('typefilter').value;parent.replaceChildren();
 const list=deviceData().filter(t=>match(t,q)&&(!status||t.status===status)&&(!type||effective(t)===type));
 for(const t of list){
  const row=node(parent,'article','','device'),main=node(row,'div','','device-main');identity(main,t);
  node(main,'span',labels[t.status]||'Aguardando','status '+(labels[t.status]?t.status:'pending'));
  node(main,'span',t.ms==null?'—':t.ms+' ms','latency');
 }
 if(!list.length)node(parent,'p',targets.length||devices.length?'Nenhum dispositivo corresponde aos filtros.':'Nenhum equipamento cadastrado. Abra Descoberta para começar.','empty');
}
function renderInventory(){
 const parent=$('targets'),q=$('inventorysearch').value;
 const open=new Set([...parent.querySelectorAll('details[open]')].map(d=>d.dataset.host));parent.replaceChildren();
 for(const t of targets.filter(t=>match(t,q))){
  const row=node(parent,'article','','device'),main=node(row,'div','','device-main inventory');identity(main,t);
  const actions=node(main,'div','','actions');const edit=node(actions,'button','Editar');edit.disabled=working;edit.onclick=()=>editTarget(t.host);
  const remove=node(actions,'button','Remover');remove.disabled=working;remove.onclick=async()=>{if(confirm('Remover '+t.name+' do monitoramento?'))await withWork(async()=>{await save(targets.filter(x=>x.host!==t.host));notice('inventorystatus','Equipamento removido.')},'inventorystatus')};
  const detail=detailsFor(row,t);detail.dataset.host=t.host;detail.open=open.has(t.host);
 }
 if(!parent.children.length)node(parent,'p','Nenhum equipamento neste inventário.','empty');
}
async function loadTargets(){if(!desktop)return;targets=await api('/api/config');renderInventory();renderDevices()}
async function loadHistory(){
 const history=await api('/api/history');const parent=$('history');parent.replaceChildren();
 for(const entry of history.slice(-30).reverse()){
  const row=node(parent,'div','','history-row');
  node(row,'span',new Date(entry.at).toLocaleString('pt-BR'));
  const count=s=>entry.devices.filter(d=>d.status===s).length;
  node(row,'span',count('online')+' online · '+count('unstable')+' instáveis · '+count('offline')+' sem resposta','history-counts');
 }
 if(!history.length)node(parent,'p','Ainda não há registros.','empty');
}
async function refresh(){
 if(refreshing)return;refreshing=true;
 try{
  const result=await api('/api/status');devices=result.devices||[];$('mode').textContent=result.demo?'DEMO':'LOCAL';
  $('message').textContent=result.demo?'Modo demonstração · dados simulados':'Monitoramento ativo · atualização a cada 30 s';
  renderSummary();if(!$('details').hidden&&activeTab==='dashboard')renderDevices();
  if(!$('details').hidden&&activeTab==='history')await loadHistory();
 }catch(e){$('message').textContent=e.message}finally{refreshing=false}
}
function setWorking(v){
 working=v;
 for(const id of ['scanbtn','import','identify','inventory-identify','range','block','cidr','consent','selectall','extended-scan','extended-identify','extended-inventory'])$(id).disabled=v;
 for(const e of document.querySelectorAll('#add button,#editform button,#targets .actions button'))e.disabled=v;
}
async function withWork(fn,errorId){
 if(working)return;setWorking(true);
 try{await fn()}catch(e){notice(errorId,e.message)}finally{setWorking(false)}
}
async function save(next){
 if(next.length>100)throw Error('Limite de 100 dispositivos cadastrados.');
 // Configuration writes can briefly overlap a monitoring cycle.
 for(let n=0;;n++){try{await api('/api/config',{method:'PUT',body:JSON.stringify(next)});break}catch(e){if(e.status!==409||n===29)throw e;await wait(1000)}}
 targets=next;await loadTargets();await refresh();
}
async function openTab(tab){
 activeTab=tab;
 for(const e of document.querySelectorAll('[data-panel]'))e.hidden=e.dataset.panel!==tab;
 for(const b of document.querySelectorAll('[data-tab]')){b.classList.toggle('active',b.dataset.tab===tab);if(b.dataset.tab===tab)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')}
 try{if(tab==='discovery'&&!hasLoadedNetworks)await loadRanges();if(tab==='history')await loadHistory();if(tab==='inventory')renderInventory();if(tab==='dashboard')renderDevices()}catch(e){$('message').textContent=e.message}
}
for(const b of document.querySelectorAll('[data-tab]'))b.onclick=()=>openTab(b.dataset.tab);
async function expand(v){
 $('details').hidden=!v;document.body.classList.toggle('expanded',v);$('expand').textContent=v?'Recolher painel':'Abrir painel';window.mini?.expand(v);renderSummary();
 if(v){await openTab(activeTab);if(desktop&&!targets.length)try{await loadTargets()}catch(e){$('message').textContent=e.message}}
}
$('expand').onclick=()=>expand($('details').hidden);
$('refresh').onclick=refresh;$('print').onclick=()=>window.print();
for(const id of ['pin','hide','opacity','startup','quit'])$(id).onclick=()=>window.mini?.control(id);
for(const id of ['search','statusfilter','typefilter'])$(id).oninput=renderDevices;
$('inventorysearch').oninput=renderInventory;
async function loadRanges(){
 const previous=networks[Number($('range').value)]?.address;
 networks=(await api('/api/networks')).filter(r=>r.blocks?.length).sort((a,b)=>Number(a.virtual)-Number(b.virtual)||Number(b.defaultRoute)-Number(a.defaultRoute));
 const select=$('range');select.replaceChildren();
 for(const [i,r] of networks.entries()){const o=node(select,'option',(r.virtual?'Virtual · ':'Rede local · ')+r.name+' — '+r.cidr);o.value=String(i)}
 const idx=previous?networks.findIndex(r=>r.address===previous):-1;select.value=String(idx>=0?idx:0);
 updateBlocks();hasLoadedNetworks=true;
}
function updateBlocks(){
 const r=$('range').value===''?null:networks[Number($('range').value)];const select=$('block');select.replaceChildren();$('consent').checked=false;$('extended-scan').checked=false;
 if(!r){$('cidr').value='';$('netinfo').textContent='Nenhuma rede local elegível.';return}
 for(const block of r.blocks){const o=node(select,'option',block);o.value=block}select.value=r.suggested;$('cidr').value=select.value;
 $('netinfo').textContent=r.address+' · '+r.blocks.length+' bloco(s) · '+(r.virtual?'Interface possivelmente virtual.':'Rede física provável. Comece pelo bloco sugerido.');
}
$('range').onchange=updateBlocks;$('block').onchange=()=>{$('cidr').value=$('block').value;$('consent').checked=false};$('cidr').oninput=()=>{$('consent').checked=false};
function renderFound(){
 const parent=$('found');parent.replaceChildren();$('found-actions').hidden=!scanResults.length;
 for(const f of scanResults){
  const row=node(parent,'article','','device'),main=node(row,'div','','device-main found');
  const cb=document.createElement('input');cb.type='checkbox';cb.value=f.host;cb.setAttribute('aria-label','Selecionar '+f.host);cb.disabled=targets.some(t=>t.host===f.host);main.append(cb);
  const info=node(main,'div');node(info,'div',f.hostname||categoryName(effective(f),f.host),'device-name');node(info,'div',f.host,'device-sub');
  const type=node(main,'div','','type-info');node(type,'div',effective(f),'type-label');node(type,'div',confidence(f),'device-sub');
  node(main,'span',cb.disabled?'Cadastrado':f.via==='tcp'?'Resposta TCP':f.via==='announcement'?'Anúncio local':'Respondeu ao ping','device-sub found-note');detailsFor(row,f);
 }
 $('import').hidden=!scanResults.some(f=>!targets.some(t=>t.host===f.host));
}
$('scan').onsubmit=e=>{e.preventDefault();if(!$('consent').checked)return;withWork(async()=>{
 scanResults=[];renderFound();notice('scanstatus','Buscando na faixa '+$('cidr').value+' e analisando dispositivos. Isso pode levar alguns minutos.');
 try{scanResults=await api('/api/discover',{method:'POST',body:JSON.stringify({cidr:$('cidr').value,confirm:true,interfaceAddress:networks[Number($('range').value)]?.address,announcements:$('extended-scan').checked,segmentAuthorized:$('extended-scan').checked})});renderFound();notice('scanstatus',scanResults.length+' dispositivos responderam. Selecione os que deseja monitorar.')}finally{$('consent').checked=false;$('extended-scan').checked=false}
},'scanstatus')};
$('selectall').onclick=()=>{for(const cb of $('found').querySelectorAll('input[type=checkbox]:not(:disabled)'))cb.checked=true};
$('import').onclick=()=>withWork(async()=>{
 const selected=new Set([...$('found').querySelectorAll('input:checked')].map(x=>x.value));const existing=new Set(targets.map(t=>t.host));
 const added=scanResults.filter(f=>selected.has(f.host)&&!existing.has(f.host)).map(f=>({name:(f.hostname||categoryName(effective(f),f.host)).slice(0,100),host:f.host,group:categoryGroup(effective(f)),type:f.via==='tcp'&&f.openPorts?.length?'tcp':'icmp',...(f.via==='tcp'&&f.openPorts?.length?{port:f.openPorts[0]}:{}),hostname:f.hostname,mac:f.mac,vendor:f.vendor,suggestion:f.suggestion,confidence:f.confidence,evidence:f.evidence||[],openPorts:f.openPorts||[],protocols:f.protocols||[],lastIdentified:effective(f)!=='Não identificado'?new Date().toISOString():null,lastResponse:new Date().toISOString()}));
 if(!added.length)throw Error('Selecione pelo menos um dispositivo ainda não cadastrado.');
 await save([...targets,...added]);renderFound();notice('scanstatus',added.length+' dispositivos adicionados ao inventário.');
},'scanstatus');
for(const id of ['manualtype','editmanualtype']){const select=$(id);const opt=node(select,'option','Automático');opt.value='';for(const type of categories){const o=node(select,'option',type);o.value=type}}
$('type').onchange=()=>{$('portfield').hidden=$('type').value==='icmp';$('port').required=$('type').value!=='icmp'};
$('add').onsubmit=e=>{e.preventDefault();withWork(async()=>{
 const host=$('host').value.trim();if(targets.some(t=>t.host===host))throw Error('Este endereço já está cadastrado.');
 const manualCategory=$('manualtype').value;const t={name:$('name').value.trim(),host,group:$('group').value.trim()||categoryGroup(manualCategory),type:$('type').value,...(manualCategory?{manualCategory}:{})};
 if(t.type!=='icmp')t.port=Number($('port').value);await save([...targets,t]);$('add').reset();$('type').onchange();notice('inventorystatus','Equipamento adicionado.');
},'inventorystatus')};
$('editprobe').onchange=()=>{$('editportfield').hidden=$('editprobe').value==='icmp';$('editport').required=$('editprobe').value!=='icmp'};
function editTarget(host){
 const t=targets.find(x=>x.host===host);if(!t)return;
 const form=$('editform');$('editname').value=t.name;$('editgroup').value=t.group||'Descobertos';$('editmanualtype').value=t.manualCategory||'';$('editprobe').value=t.type||'icmp';$('editport').value=t.port||'';$('editprobe').onchange();form.hidden=false;
 form.onsubmit=e=>{e.preventDefault();withWork(async()=>{
 const manualCategory=$('editmanualtype').value;await save(targets.map(x=>x.host===host?{...x,name:$('editname').value.trim(),group:$('editgroup').value.trim(),manualCategory,type:$('editprobe').value,port:$('editprobe').value==='icmp'?null:Number($('editport').value)}:x));form.hidden=true;notice('inventorystatus','Equipamento atualizado.');
 },'inventorystatus')};
 form.scrollIntoView({block:'nearest'});
}
$('editcancel').onclick=()=>{$('editform').hidden=true};
function identifyDevices(){
 if(!targets.length){notice(activeTab==='inventory'?'inventorystatus':'identifystatus','Adicione equipamentos primeiro na aba Descoberta.');return}
 const id=activeTab==='inventory'?'inventorystatus':'identifystatus';
 const extended=$(activeTab==='inventory'?'extended-inventory':'extended-identify').checked;
 return withWork(async()=>{
  notice(id,extended?'Identificando equipamentos e consultando anúncios locais autorizados...':'Identificando equipamentos cadastrados na rede local...');
  const info=await api('/api/identify',{method:'POST',body:JSON.stringify({announcements:extended,segmentAuthorized:extended})});const map=new Map(info.map(x=>[x.host,x]));let identified=0,unknown=0,retained=0,skipped=0,noResponse=0;
  const next=targets.map(t=>{
   const f=map.get(t.host);if(!f){skipped++;return t}
   const known=f.suggestion!=='Não identificado';
   if(!f.responded)noResponse++;
   const sameMac=!t.mac||!f.mac||t.mac===f.mac;
   // Do not replace a past classification solely because an offline device gave no evidence.
   const noFreshEvidence=!f.responded&&!f.hostname&&!f.vendor&&!f.openPorts?.length;
   const keep=!known&&noFreshEvidence&&sameMac&&t.suggestion&&t.suggestion!=='Não identificado';
   const suggestion=keep?t.suggestion:f.suggestion;
   if(t.manualCategory||known)identified++;else if(keep)retained++;else unknown++;
   const autoName=t.name===t.host||(t.suggestion&&t.name===categoryName(t.suggestion,t.host));
   const autoGroup=['Descobertos','Não identificado','Default','Rede'].includes(t.group)||(t.suggestion&&t.group===categoryGroup(t.suggestion));
   return {...t,name:autoName&&!t.manualCategory?categoryName(suggestion,t.host):t.name,group:autoGroup&&!t.manualCategory?categoryGroup(suggestion):t.group,hostname:f.hostname||null,mac:f.mac||null,vendor:f.vendor||null,suggestion,confidence:keep?'Baixa':f.confidence,evidence:keep?['Identificação anterior; sem confirmação nesta consulta.']:f.evidence||[],openPorts:f.openPorts||[],protocols:keep?(t.protocols||[]):(f.protocols||[]),lastIdentified:known?new Date().toISOString():t.lastIdentified||null,lastResponse:f.responded?new Date().toISOString():t.lastResponse||null};
  });
  await save(next);notice(id,identified+' com tipo definido · '+unknown+' sem evidência · '+retained+' classificação anterior preservada · '+noResponse+' sem resposta direta na identificação'+(skipped?' · '+skipped+' fora do escopo local':'')+'. Tipos manuais preservados.');
 },id);
}
$('identify').onclick=identifyDevices;$('inventory-identify').onclick=identifyDevices;
$('web').onclick=async()=>{try{const remote=await window.mini.web();$('webinfo').textContent=remote?'Sessão HTTPS somente leitura: '+remote:'Painel web local aberto.'}catch(e){$('webinfo').textContent=e.message}};
(async()=>{
 if(desktop){token=await window.mini.auth();$('auth').hidden=true;$('controls').hidden=false;for(const el of document.querySelectorAll('.desktop-only'))el.hidden=false;await loadTargets()}
 if(viewToken)$('auth').hidden=true;
 if(!desktop)await expand(true);
 await refresh();setInterval(refresh,10000);
})().catch(e=>{$('message').textContent=e.message});
