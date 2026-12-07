import {execFile} from 'node:child_process';
import net from 'node:net';
import {Resolver} from 'node:dns/promises';
import {networkInterfaces} from 'node:os';
import {probe} from './monitor.mjs';
function ip(s){if(typeof s!=='string'||!/^\d{1,3}(\.\d{1,3}){3}$/.test(s))throw Error('IPv4 inválido');const a=s.split('.').map(Number);if(a.some(n=>n>255))throw Error('IPv4 inválido');return a.reduce((n,b)=>(n*256+b)>>>0,0)}
function str(n){return [24,16,8,0].map(b=>(n>>>b)&255).join('.')}
function privateIP(n){return (n>>>24)===10||(n>>>20)===0xac1||(n>>>16)===0xc0a8}
export function localRanges(){return Object.values(networkInterfaces()).flat().filter(x=>x&&x.family==='IPv4'&&!x.internal&&privateIP(ip(x.address))).map(x=>({address:x.address,netmask:x.netmask,suggested:str(ip(x.address)&0xffffff00)+'/24'}))}
export function scanHosts(cidr,ranges=localRanges()){const [address,prefix,...rest]=String(cidr).split('/');if(rest.length||!/^2[4-9]$|^30$/.test(prefix))throw Error('Use /24 até /30');const n=ip(address),size=2**(32-Number(prefix)),start=Math.floor(n/size)*size,end=start+size-1;if(!privateIP(start)||!privateIP(end)||!ranges.some(r=>{const mask=ip(r.netmask),base=(ip(r.address)&mask)>>>0;return ((start&mask)>>>0)===base&&((end&mask)>>>0)===base}))throw Error('Faixa fora da rede local privada');return Array.from({length:size-2},(_,i)=>str(start+i+1))}
export function parseNeighbors(output){const result=new Map();for(const line of output.split(/\r?\n/)){const m=line.match(/^\s*(\d+\.\d+\.\d+\.\d+)\s+([\da-f]{2}(?:[:-][\da-f]{2}){5})\s/i);if(m)result.set(m[1],m[2].toUpperCase().replace(/-/g,':'))}return result}
export function suggestCategory(name){const n=String(name||'').toLowerCase();if(/camera|camara|cftv|hikvision|dahua|ipcam/.test(n))return 'Câmera (sugestão)';if(/router|roteador|mikrotik|accesspoint|access-point|unifi|gateway/.test(n))return 'Rede (sugestão)';if(/desktop|notebook|laptop|workstation|lab-pc/.test(n))return 'Computador (sugestão)';if(/printer|impressora/.test(n))return 'Impressora (sugestão)';return 'Não identificado'}
const FINGERPRINT_PORTS=[22,53,80,135,139,443,445,515,554,631,8000,8080,8291,8728,8729,9100,3389,34567,37777,5985];
export function classifyDevice(hostname,openPorts=[]){
 const named=suggestCategory(hostname);
 if(named!=='Não identificado'){
  const suggestion=named.replace(' (sugestão)','').replace(/^Rede$/,'Equipamento de rede');
  return {suggestion,confidence:'Alta',evidence:[`Nome DNS: ${hostname}`]};
 }
 const p=new Set(openPorts),has=(...ports)=>ports.some(x=>p.has(x));
 const evidence=openPorts.length?[`Portas TCP abertas: ${openPorts.join(', ')}`]:[];
 if(has(554,37777,34567)||(p.has(8000)&&has(80,443)))return {suggestion:'Câmera',confidence:'Alta',evidence};
 if(has(8291,8728,8729))return {suggestion:'Roteador / Access Point',confidence:'Alta',evidence};
 if(p.has(53)&&has(80,443,22))return {suggestion:'Roteador / Access Point',confidence:'Média',evidence};
 if(p.has(445)&&has(135,139,3389,5985))return {suggestion:'Computador',confidence:'Alta',evidence};
 if(has(9100,631,515))return {suggestion:'Impressora',confidence:'Alta',evidence};
 if(has(22)&&has(80,443,8080))return {suggestion:'Equipamento de rede',confidence:'Média',evidence};
 return {suggestion:'Não identificado',confidence:'Insuficiente',evidence};
}
function tcpOpen(host,port,timeout=400){return new Promise(resolve=>{const socket=net.createConnection({host,port});let settled=false;const finish=value=>{if(settled)return;settled=true;socket.destroy();resolve(value)};socket.setTimeout(timeout);socket.once('connect',()=>finish(true));socket.once('error',()=>finish(false));socket.once('timeout',()=>finish(false));})}
async function fingerprintHost(host,hostname){
 const named=classifyDevice(hostname,[]);
 if(named.confidence==='Alta')return {...named,openPorts:[]};
 const results=await Promise.all(FINGERPRINT_PORTS.map(async port=>[port,await tcpOpen(host,port)]));
 const openPorts=results.filter(([,open])=>open).map(([port])=>port);
 return {...classifyDevice(hostname,openPorts),openPorts};
}
async function resolveHostname(host){try{return (await new Resolver({timeout:800,tries:1}).reverse(host))[0]?.slice(0,253)||null}catch{return null}}
async function neighborsMap(){return process.platform==='win32'?await new Promise(resolve=>execFile('arp',['-a'],{timeout:3000,windowsHide:true},(e,out)=>resolve(e?new Map():parseNeighbors(out)))):new Map()}
export async function discover(cidr){
 const hosts=scanHosts(cidr),found=[];let index=0;
 await Promise.all(Array.from({length:8},async()=>{while(index<hosts.length){const host=hosts[index++],r=await probe({name:host,host,type:'icmp',group:'Descobertos'});if(r.status!=='offline')found.push({host,hostname:await resolveHostname(host),ms:r.ms})}}));
 const neighbors=await neighborsMap(),enriched=[];
 for(let i=0;i<found.length;i+=4)enriched.push(...await Promise.all(found.slice(i,i+4).map(async f=>({...f,...await fingerprintHost(f.host,f.hostname),mac:neighbors.get(f.host)||null}))));
 return enriched.sort((a,b)=>ip(a.host)-ip(b.host));
}
export async function identifyTargets(targets){
 const ranges=localRanges();
 const eligible=targets.filter(t=>{try{const n=ip(t.host);return privateIP(n)&&ranges.some(r=>((n&ip(r.netmask))>>>0)===((ip(r.address)&ip(r.netmask))>>>0))}catch{return false}});
 const neighbors=await neighborsMap(),found=[];
 for(let i=0;i<eligible.length;i+=4)found.push(...await Promise.all(eligible.slice(i,i+4).map(async t=>{const hostname=await resolveHostname(t.host),fingerprint=await fingerprintHost(t.host,hostname);return {host:t.host,hostname,mac:neighbors.get(t.host)||null,...fingerprint}})));
 return found;
}
