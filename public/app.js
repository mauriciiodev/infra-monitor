const $=id=>document.getElementById(id);let previous=new Map();
async function get(path){const r=await fetch(path,{headers:{Authorization:'Bearer '+$('token').value}});if(!r.ok)throw Error('Servidor indisponível ou token inválido');return r.json()}
function node(parent,tag,value,cls){const e=document.createElement(tag);e.textContent=value;if(cls)e.className=cls;parent.append(e);return e}
async function refresh(){try{const {demo,devices}=await get('/api/status');$('mode').textContent=demo?'DEMO':'LOCAL';$('message').textContent='';$('summary').replaceChildren();$('devices').replaceChildren();
 for(const s of ['online','offline','unstable']){const el=node($('summary'),'div',s,'metric '+s);node(el,'strong',devices.filter(d=>d.status===s).length)}
 for(const d of devices){node($('devices'),'div',d.group+' / '+d.name+' — '+d.status+' — '+(d.ms??'—')+' ms','device '+d.status);if(previous.has(d.name)&&previous.get(d.name)!==d.status)$('message').textContent=d.name+': '+d.status;previous.set(d.name,d.status)}
 if(!$('details').hidden){const h=await get('/api/history');$('history').replaceChildren();for(const entry of h.slice(-10).reverse())node($('history'),'p',entry.at+' — '+entry.devices.filter(d=>d.status==='offline').length+' offline')}
 }catch(e){$('message').textContent=e.message;$('summary').replaceChildren();$('devices').replaceChildren();$('history').replaceChildren()}}
$('expand').onclick=()=>{$('details').hidden=!$('details').hidden;window.mini?.expand(!$('details').hidden);refresh()};$('refresh').onclick=refresh;$('print').onclick=()=>{ $('details').hidden=false;refresh().then(()=>window.print())};refresh();setInterval(refresh,10000);
