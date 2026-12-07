const $=id=>document.getElementById(id);let previous=new Map(),token='',targets=[],refreshing=false,viewToken=new URLSearchParams(location.hash.slice(1)).get('view')||'';if(viewToken)history.replaceState(null,'',location.pathname);
async function api(path,options={}){const r=await fetch(path,{...options,headers:{Authorization:'Bearer '+(window.mini?token:viewToken||$('token').value),'Content-Type':'application/json'}});if(!r.ok)throw Error('Falha na solicitação ('+r.status+'). Tente novamente.');return r.json()}
function node(parent,tag,value,cls){const e=document.createElement(tag);e.textContent=value;if(cls)e.className=cls;parent.append(e);return e}
async function refresh(){if(refreshing)return;refreshing=true;try{const {demo,devices}=await api('/api/status');$('mode').textContent=demo?'DEMO':'LOCAL';$('message').textContent=demo?'Dados de demonstração':'Monitoramento local ativo';$('summary').replaceChildren();$('devices').replaceChildren();
for(const [s,label] of [['online','Online'],['offline','Offline'],['unstable','Instável']]){const el=node($('summary'),'div',label,'metric '+s);node(el,'strong',devices.filter(d=>d.status===s).length)}
for(const d of devices){node($('devices'),'div',d.group+' / '+d.name+(d.host&&d.host!==d.name?' ('+d.host+')':'')+' · '+(d.suggestion||'Não identificado')+(d.suggestion&&d.suggestion!=='Não identificado'?' ('+(d.confidence||'estimativa')+')':'')+' — '+({online:'online',offline:'sem resposta',unstable:'instável'}[d.status]||d.status)+' — '+(d.ms==null?'—':d.ms+' ms'),'device '+d.status);if(!demo&&previous.has(d.name)&&previous.get(d.name)!==d.status){$('message').textContent=d.name+': '+d.status;}previous.set(d.name,d.status)}
if(!$('details').hidden){const h=await api('/api/history');$('history').replaceChildren();for(const e of h.slice(-10).reverse())node($('history'),'p',new Date(e.at).toLocaleString('pt-BR')+' — '+e.devices.filter(d=>d.status==='offline').length+' offline')}
}catch(e){$('message').textContent=e.message;$('summary').replaceChildren();$('devices').replaceChildren();$('history').replaceChildren()}finally{refreshing=false}}
async function loadTargets(){targets=await api('/api/config');$('targets').replaceChildren();targets.forEach((t,i)=>{const info=' · Tipo provável: '+(t.suggestion||'Não identificado')+(t.suggestion&&t.suggestion!=='Não identificado'?' ('+(t.confidence||'heurística')+')':'');const evidence=t.evidence?.length?' · '+t.evidence.join('; '):'';const row=node($('targets'),'div',t.name+' · '+t.host+(t.hostname?' · DNS '+t.hostname:'')+(t.mac?' · MAC '+t.mac:'')+info+evidence,'device');const edit=node(row,'button','Editar');edit.onclick=()=>editTarget(i);const b=node(row,'button','Remover');b.onclick=()=>save(targets.filter((_,j)=>i!==j))})}
async function save(next){try{await api('/api/config',{method:'PUT',body:JSON.stringify(next)});previous.clear();await loadTargets();await refresh();return true}catch(e){$('message').textContent=e.message;return false}}
$('add').onsubmit=e=>{e.preventDefault();const t={name:$('name').value,host:$('host').value,group:$('group').value||'Rede',type:$('type').value};if(t.type!=='icmp')t.port=Number($('port').value);save([...targets,t])};
$('expand').onclick=async()=>{$('details').hidden=!$('details').hidden;$('expand').textContent=$('details').hidden?'Detalhes':'Recolher';window.mini?.expand(!$('details').hidden);if(window.mini&&!$('details').hidden)try{await loadTargets();await loadRanges()}catch(e){$('message').textContent=e.message}refresh()};
$('refresh').onclick=refresh;$('print').onclick=()=>window.print();for(const id of ['pin','hide','opacity','startup','quit'])$(id).onclick=()=>window.mini?.control(id);
(async()=>{if(viewToken&&!window.mini){$('auth').hidden=true;$('details').hidden=false;$('expand').textContent='Recolher'}if(window.mini){token=await window.mini.auth();$('auth').hidden=true;$('controls').hidden=false;$('settings').hidden=false}await refresh();setInterval(refresh,10000);if(window.mini){try{await loadTargets();if(targets.length)identifyDevices(true)}catch(e){$('message').textContent='Identificação automática: '+e.message}}})().catch(e=>{$('message').textContent=e.message});

let networks=[];
async function loadRanges(){
 networks=await api('/api/networks');
 const select=$('range'),previous=select.value;
 select.replaceChildren();
 for(const [i,r] of networks.entries()){
  if(!r.blocks?.length)continue;
  const o=node(select,'option',(r.virtual?'Virtual provável — ':'Interface — ')+r.name+' · '+r.cidr+' · IP '+r.address);o.value=String(i);
 }
 if([...select.options].some(o=>o.value===previous))select.value=previous;
 updateBlocks();
}
function updateBlocks(){
 const r=$('range').value===''?null:networks[Number($('range').value)],select=$('block');
 select.replaceChildren();
 $('consent').checked=false;
 if(!r||!r.blocks?.length){$('cidr').value='';$('netinfo').textContent='Nenhuma faixa local elegível.';return}
 for(const block of r.blocks){const o=node(select,'option',block);o.value=block}
 select.value=r.suggested;
 $('cidr').value=select.value;
 $('netinfo').textContent='Rede real: '+r.cidr+' · '+r.blocks.length+' bloco(s) disponível(is). '+(r.virtual?'Interface possivelmente virtual. ':'')+'Verifique um bloco autorizado por vez.';
}
$('range').onchange=updateBlocks;
$('block').onchange=()=>{$('cidr').value=$('block').value;$('consent').checked=false};
$('cidr').oninput=()=>{$('consent').checked=false};
$('scan').onsubmit=async e=>{e.preventDefault();if(!$('consent').checked)return;$('scanbtn').disabled=true;$('import').hidden=true;$('found').replaceChildren();$('scanstatus').textContent='Verificando faixa autorizada…';try{const found=await api('/api/discover',{method:'POST',body:JSON.stringify({cidr:$('cidr').value,confirm:true})});for(const f of found){const row=node($('found'),'label','', 'device');const cb=document.createElement('input');cb.type='checkbox';cb.value=f.host;cb.dataset.hostname=f.hostname||f.host;cb.dataset.suggestion=f.suggestion||'Não identificado';cb.disabled=targets.some(t=>t.host===f.host);row.append(cb,document.createTextNode((f.hostname?f.hostname+' · ':'')+f.host+(f.mac?' · MAC '+f.mac:'')+' · '+(f.suggestion||'Não identificado')+(cb.disabled?' — cadastrado':' — respondeu ao ICMP')))}$('scanstatus').textContent=found.length+' dispositivos responderam. Ausência de resposta não confirma desligamento.';$('import').hidden=!found.length}catch(e){$('scanstatus').textContent=e.message}finally{$('scanbtn').disabled=false;$('consent').checked=false}};
$('import').onclick=async()=>{try{await loadTargets();const selected=[...$('found').querySelectorAll('input:checked')].map(x=>({host:x.value,name:x.dataset.hostname||x.value,suggestion:x.dataset.suggestion})).filter(item=>!targets.some(t=>t.host===item.host));if(targets.length+selected.length>100)throw Error('Limite de 100 dispositivos');if(!await save([...targets,...selected.map(item=>({name:item.name.slice(0,100),host:item.host,group:item.suggestion&&item.suggestion!=='Não identificado'?categoryGroup(item.suggestion):'Descobertos',type:'icmp'}))]))return;await identifyDevices(true);$('import').hidden=true;$('found').replaceChildren()}catch(e){$('scanstatus').textContent=e.message}};
$('web').onclick=async()=>{try{const remote=await window.mini.web();$('webinfo').textContent=remote?'Acesso remoto somente leitura (link de sessão): '+remote:'Cliente Web aberto neste computador. Acesso remoto HTTPS não configurado.'}catch(e){$('webinfo').textContent=e.message}};

function editTarget(i){const t=targets[i];const form=$('editform');$('editname').value=t.name;$('editgroup').value=t.group||'Rede';form.hidden=false;form.onsubmit=async e=>{e.preventDefault();const name=$('editname').value.trim(),group=$('editgroup').value.trim();if(!name)return;if(await save(targets.map((x,j)=>j===i?{...x,name,group}:x)))form.hidden=true};$('editcancel').onclick=()=>form.hidden=true;form.scrollIntoView({block:'nearest'})}

function categoryGroup(s){return ({'Câmera':'Câmeras','Computador':'Computadores','Roteador / Access Point':'Rede / Wi-Fi','Equipamento de rede':'Rede / Wi-Fi','Impressora':'Impressoras'})[s]||'Descobertos'}
function categoryName(s,host){const last=host.split('.').pop();return ({'Câmera':'Câmera '+last,'Computador':'PC '+last,'Roteador / Access Point':'Rede '+last,'Equipamento de rede':'Rede '+last,'Impressora':'Impressora '+last})[s]||host}
async function identifyDevices(silent=false){const b=$('identify'),s=$('identifystatus');if(b)b.disabled=true;if(s)s.textContent='Analisando DNS e serviços de rede…';try{const info=await api('/api/identify',{method:'POST'});await loadTargets();const map=new Map(info.map(x=>[x.host,x]));let classified=0,unknown=0,macs=0;const next=targets.map(t=>{const f=map.get(t.host);if(!f)return t;const known=f.suggestion!=='Não identificado';if(known)classified++;else unknown++;if(f.mac)macs++;const placeholder=['Descobertos','Não identificado','Default','Rede'].includes(t.group);const autoName=t.name===t.host||Boolean(t.suggestion&&t.name===categoryName(t.suggestion,t.host));const autoGroup=placeholder||Boolean(t.suggestion&&t.group===categoryGroup(t.suggestion));const name=autoName?(known?categoryName(f.suggestion,t.host):t.host):t.name;return {...t,name,hostname:f.hostname||t.hostname||null,mac:f.mac||t.mac||null,suggestion:f.suggestion,confidence:f.confidence,evidence:f.evidence||[],openPorts:f.openPorts||[],group:autoGroup?(known?categoryGroup(f.suggestion):'Descobertos'):t.group}});const ok=await save(next);const message=ok?'Identificação concluída: '+classified+' classificados, '+unknown+' sem evidências suficientes e '+macs+' MAC encontrados.':'Não foi possível salvar a identificação.';if(s)s.textContent=message;if(silent)$('message').textContent=message;return ok}catch(e){if(s)s.textContent=e.message;if(silent)$('message').textContent='Identificação automática: '+e.message;return false}finally{if(b)b.disabled=false}}
$('identify').onclick=()=>identifyDevices(false);
