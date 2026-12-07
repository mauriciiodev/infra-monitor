import {execFile} from 'node:child_process';
import net from 'node:net';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
let vendorLookup=null;
try{vendorLookup=require('mac-oui-lookup').getVendor}catch{}
import {Resolver} from 'node:dns/promises';
import {networkInterfaces} from 'node:os';
import {probe} from './monitor.mjs';
function ip(s){if(typeof s!=='string'||!/^\d{1,3}(\.\d{1,3}){3}$/.test(s))throw Error('IPv4 inválido');const a=s.split('.').map(Number);if(a.some(n=>n>255))throw Error('IPv4 inválido');return a.reduce((n,b)=>(n*256+b)>>>0,0)}
function str(n){return [24,16,8,0].map(b=>(n>>>b)&255).join('.')}
function privateIP(n){return (n>>>24)===10||(n>>>20)===0xac1||(n>>>16)===0xc0a8}
// Keep each explicit discovery request bounded to a single local block.
function subnet(address,netmask){
 const a=ip(address),mask=ip(netmask),prefix=Math.clz32((~mask)>>>0);
 if(mask!==(prefix===0?0:(0xffffffff<<(32-prefix))>>>0))throw Error('Máscara inválida');
 const size=2**(32-prefix),start=(a&mask)>>>0;
 return {prefix,start,end:start+size-1};
}
export function describeRanges(interfaces){
 const result=[];
 for(const [name,entries] of Object.entries(interfaces)){
  for(const x of entries||[]){
   if(!x||x.family!=='IPv4'||x.internal)continue;
   try{
    const {prefix,start,end}=subnet(x.address,x.netmask);
    if(!privateIP(start)||!privateIP(end))continue;
    const virtual=/vethernet|hyper-v|virtual|vmware|vbox|docker|wsl|loopback|tun|tap|vpn/i.test(name);
    const blockPrefix=Math.max(24,prefix),size=2**(32-blockPrefix);
    const suggested=str(Math.floor(ip(x.address)/size)*size)+'/'+blockPrefix;
    // Never enumerate very large address spaces in the UI.
    const blocks=prefix>=20&&prefix<=30?Array.from({length:2**(blockPrefix-prefix)},(_,i)=>str(start+i*size)+'/'+blockPrefix):prefix<20?[suggested]:[];
    result.push({name,address:x.address,netmask:x.netmask,cidr:str(start)+'/'+prefix,prefix,virtual,suggested,blocks});
   }catch{}
  }
 }
 return result.sort((a,b)=>Number(a.virtual)-Number(b.virtual)||a.name.localeCompare(b.name));
}
export function localRanges(){return describeRanges(networkInterfaces())}
export function scanHosts(cidr,ranges=localRanges()){
 const [address,prefix,...rest]=String(cidr).split('/');
 if(rest.length||!/^2[4-9]$|^30$/.test(prefix))throw Error('Selecione um bloco /24 até /30 da rede local');
 const n=ip(address),size=2**(32-Number(prefix)),start=Math.floor(n/size)*size,end=start+size-1;
 const parent=ranges.map(r=>{try{return subnet(r.address,r.netmask)}catch{return null}}).filter(r=>r&&start>=r.start&&end<=r.end).sort((a,b)=>b.prefix-a.prefix)[0];
 if(!privateIP(start)||!privateIP(end)||!parent)throw Error('Faixa fora da rede local privada');
 // A /24 slice of a larger LAN is not a distinct subnet: its .0/.255
 // may be valid hosts. Exclude only the actual LAN boundaries in this case.
 const split=Number(prefix)===24&&parent.prefix<24;
 const first=split?Math.max(start,parent.start+1):start+1;
 const last=split?Math.min(end,parent.end-1):end-1;
 return Array.from({length:Math.max(0,last-first+1)},(_,i)=>str(first+i));
}
export function parseNeighbors(output){const result=new Map();for(const line of output.split(/\r?\n/)){const m=line.match(/^\s*(\d+\.\d+\.\d+\.\d+)\s+([\da-f]{2}(?:[:-][\da-f]{2}){5})\s/i);if(m)result.set(m[1],m[2].toUpperCase().replace(/-/g,':'))}return result}
// DNS names are hints, not proof of a device's physical role.
function virtualName(name){
 return /(?:^|[.-])docker(?:[.-]|$)|(?:^|[.-])wsl(?:[.-]|$)|(?:^|[.-])host\.docker\.internal$/.test(name);
}
export function suggestCategory(name){
 const n=String(name||'').toLowerCase().replace(/\.$/,'');
 if(virtualName(n))return 'Não identificado';
 if(/(?:^|[.-])(?:camera|camara|cftv|hikvision|dahua|ipcam|ipc)(?:[.-]|\d|$)/.test(n))return 'Câmera (sugestão)';
 if(/(?:^|[.-])(?:router|roteador|mikrotik|accesspoint|access-point|unifi|gateway)(?:[.-]|\d|$)/.test(n))return 'Rede (sugestão)';
 if(/(?:^|[.-])(?:pc|desktop|notebook|laptop|workstation|lab-pc|windows)(?:[.-]|\d|$)/.test(n))return 'Computador (sugestão)';
 if(/(?:^|[.-])(?:printer|impressora)(?:[.-]|\d|$)/.test(n))return 'Impressora (sugestão)';
 return 'Não identificado';
}
const FINGERPRINT_PORTS=[22,53,80,135,139,443,445,515,554,631,8000,8080,8291,8728,8729,9100,3389,34567,37777,5985];
export function macInfo(mac,{shared=false,lookup=vendorLookup}={}){
 if(!mac)return {vendor:null,reason:null};
 const n=String(mac).replace(/[:-]/g,'');
 if(!/^[0-9a-f]{12}$/i.test(n)||/^0{12}$/.test(n))return {vendor:null,reason:null};
 if(shared)return {vendor:null,reason:'MAC compartilhado entre IPs; fabricante não usado para classificar'};
 if(parseInt(n.slice(0,2),16)&3)return {vendor:null,reason:'MAC administrado localmente ou multicast; fabricante não confiável'};
 try{const vendor=lookup?.(mac);return {vendor:typeof vendor==='string'&&vendor.trim()?vendor.trim().slice(0,120):null,reason:null}}catch{return {vendor:null,reason:null}}
}
export function parseGateways(output){
 const out=new Set();
 for(const line of String(output).split(/\r?\n/)){
  const host=line.trim();
  try{if(privateIP(ip(host)))out.add(host)}catch{}
 }
 return out;
}
async function localGateways(){
 if(process.platform!=='win32')return new Set();
 return new Promise(resolve=>execFile('powershell.exe',['-NoProfile','-NonInteractive','-Command','Get-NetIPConfiguration | ForEach-Object { $_.IPv4DefaultGateway.NextHop }'],{timeout:8000,windowsHide:true},(e,out)=>resolve(e?new Set():parseGateways(out))));
}
function vendorCategory(vendor){
 const v=String(vendor||'');
 if(/hikvision|dahua|axis communications|vivotek|reolink/i.test(v))return 'Câmera';
 if(/mikrotik|ubiquiti|tp-link|netgear/i.test(v))return 'Roteador / Access Point';
 return 'Não identificado';
}
export function classifyDevice(hostname,openPorts=[],{isLocal=false,isGateway=false,vendor=null,macReason=null}={}){
 const n=String(hostname||'').toLowerCase().replace(/\.$/,'');
 const p=new Set(openPorts),has=(...ports)=>ports.some(x=>p.has(x));
 const evidence=[];
 if(hostname)evidence.push(`Nome DNS: ${hostname}`);
 if(vendor)evidence.push(`Fabricante do MAC: ${vendor} (não confirma o tipo)`);
 if(macReason)evidence.push(macReason);
 if(openPorts.length)evidence.push(`Portas TCP abertas: ${openPorts.join(', ')}`);
 const result=(suggestion,confidence,reason)=>({suggestion,confidence,evidence:reason?[...evidence,reason]:evidence});
 if(isLocal)return result('Computador','Alta','Endereço de interface do computador que executa o monitor');
 if(isGateway)return result('Roteador / Access Point','Alta','Gateway IPv4 configurado no Windows; indica a função de rede, não o modelo físico');
 if(virtualName(n))return result('Não identificado','Insuficiente','DNS de ambiente virtual; não identifica equipamento físico');
 const named=suggestCategory(n).replace(' (sugestão)','').replace(/^Rede$/,'Roteador / Access Point');
 const candidates=[];
 const add=(type,reason,strong=false)=>candidates.push({type,reason,strong});
 if(has(554,37777,34567))add('Câmera','Serviço compatível com vídeo IP; pode também ser gravador ou servidor',p.has(554)&&has(37777,34567));
 if(has(8291,8728,8729))add('Roteador / Access Point','Serviço compatível com administração de roteador',p.has(8291)&&has(8728,8729));
 else if(p.has(53)&&has(80,443,22))add('Roteador / Access Point','DNS e administração; também podem existir em servidores');
 if(has(3389,5985)||(p.has(445)&&has(135,139)))add('Computador','Serviços compatíveis com computador Windows; pode ser servidor',p.has(445)&&has(135,139,3389,5985));
 if(has(9100,631,515))add('Impressora','Serviço compatível com impressão',p.has(9100)&&has(631,515));
 if(candidates.length>1)return result('Não identificado','Insuficiente','Serviços de categorias diferentes; classificação ambígua');
 if(candidates.length===1){
  const c=candidates[0];
  if(named!=='Não identificado'&&named!==c.type)return result('Não identificado','Insuficiente','Nome DNS e serviços indicam categorias diferentes');
  return result(c.type,c.strong||named===c.type?'Alta':'Média',c.reason);
 }
 const vendorType=vendorCategory(vendor);
 if(named!=='Não identificado'&&vendorType!=='Não identificado'&&named!==vendorType)return result('Não identificado','Insuficiente','DNS e fabricante sugerem tipos diferentes');
 if(named!=='Não identificado')return result(named,'Média','Sugestão baseada apenas no nome DNS');
 if(vendorType!=='Não identificado')return result(vendorType,'Baixa','Fabricante associado à categoria; pode fabricar outros equipamentos');
 return result('Não identificado','Insuficiente','Sem evidências específicas suficientes');
}
function tcpOpen(host,port,timeout=400){return new Promise(resolve=>{const socket=net.createConnection({host,port});let settled=false;const finish=value=>{if(settled)return;settled=true;socket.destroy();resolve(value)};socket.setTimeout(timeout);socket.once('connect',()=>finish(true));socket.once('error',()=>finish(false));socket.once('timeout',()=>finish(false));})}
async function fingerprintHost(host,hostname){
 const isLocal=localRanges().some(r=>r.address===host);
 if(isLocal)return {isLocal,openPorts:[]};
 const results=await Promise.all(FINGERPRINT_PORTS.map(async port=>[port,await tcpOpen(host,port)]));
 const openPorts=results.filter(([,open])=>open).map(([port])=>port);
 return {isLocal,openPorts};
}
export function enrichFingerprints(found,neighbors,gateways){
 const counts=new Map();
 for(const mac of neighbors.values())counts.set(mac,(counts.get(mac)||0)+1);
 return found.map(f=>{
  const mac=neighbors.get(f.host)||null;
  const {vendor,reason}=macInfo(mac,{shared:(counts.get(mac)||0)>1});
  const {isLocal,openPorts,...base}=f;
  return {...base,mac,openPorts,...classifyDevice(f.hostname,openPorts,{isLocal,isGateway:gateways.has(f.host),vendor,macReason:reason})};
 });
}
async function resolveHostname(host){try{return (await new Resolver({timeout:800,tries:1}).reverse(host))[0]?.slice(0,253)||null}catch{return null}}
async function neighborsMap(){return process.platform==='win32'?await new Promise(resolve=>execFile('arp',['-a'],{timeout:3000,windowsHide:true},(e,out)=>resolve(e?new Map():parseNeighbors(out)))):new Map()}
export async function discover(cidr){
 const hosts=scanHosts(cidr),found=[];let index=0;
 await Promise.all(Array.from({length:8},async()=>{while(index<hosts.length){const host=hosts[index++],r=await probe({name:host,host,type:'icmp',group:'Descobertos'});if(r.status!=='offline')found.push({host,hostname:await resolveHostname(host),ms:r.ms})}}));
 const enriched=[];
 for(let i=0;i<found.length;i+=4)enriched.push(...await Promise.all(found.slice(i,i+4).map(async f=>({...f,...await fingerprintHost(f.host,f.hostname)}))));
 const [neighbors,gateways]=await Promise.all([neighborsMap(),localGateways()]);
 return enrichFingerprints(enriched,neighbors,gateways).sort((a,b)=>ip(a.host)-ip(b.host));
}
export async function identifyTargets(targets){
 const ranges=localRanges();
 const eligible=targets.filter(t=>{try{const n=ip(t.host);return privateIP(n)&&ranges.some(r=>((n&ip(r.netmask))>>>0)===((ip(r.address)&ip(r.netmask))>>>0))}catch{return false}});
 const found=[];
 for(let i=0;i<eligible.length;i+=4)found.push(...await Promise.all(eligible.slice(i,i+4).map(async t=>{const hostname=await resolveHostname(t.host),fingerprint=await fingerprintHost(t.host,hostname);return {host:t.host,hostname,...fingerprint}})));
 const [neighbors,gateways]=await Promise.all([neighborsMap(),localGateways()]);
 return enrichFingerprints(found,neighbors,gateways);
}
