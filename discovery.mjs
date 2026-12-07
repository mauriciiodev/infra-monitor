import {execFile} from 'node:child_process';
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
export async function discover(cidr){const hosts=scanHosts(cidr),found=[];let index=0;await Promise.all(Array.from({length:8},async()=>{while(index<hosts.length){const host=hosts[index++];const r=await probe({name:host,host,type:'icmp',group:'Descobertos'});if(r.status!=='offline'){let hostname=null;const resolver=new Resolver({timeout:800,tries:1});try{const names=await resolver.reverse(host);hostname=names[0]?.slice(0,253)||null}catch{}found.push({host,hostname,ms:r.ms})}}}));const neighbors=process.platform==='win32'?await new Promise(resolve=>execFile('arp',['-a'],{timeout:3000,windowsHide:true},(e,out)=>resolve(e?new Map():parseNeighbors(out)))):new Map();return found.map(f=>({...f,mac:neighbors.get(f.host)||null,suggestion:suggestCategory(f.hostname)})).sort((a,b)=>ip(a.host)-ip(b.host))}

export async function identifyTargets(targets){
 const neighbors=process.platform==='win32'?await new Promise(resolve=>execFile('arp',['-a'],{timeout:3000,windowsHide:true},(e,out)=>resolve(e?new Map():parseNeighbors(out)))):new Map();
 const result=[];
 for(let i=0;i<targets.length;i+=8){
  result.push(...await Promise.all(targets.slice(i,i+8).map(async t=>{
   let hostname=null;try{const n=ip(t.host);if(privateIP(n)&&localRanges().some(r=>{const mask=ip(r.netmask);return ((n&mask)>>>0)===((ip(r.address)&mask)>>>0)})){const resolver=new Resolver({timeout:800,tries:1});const names=await resolver.reverse(t.host);hostname=names[0]?.slice(0,253)||null}}catch{}
   return {host:t.host,hostname,mac:neighbors.get(t.host)||null,suggestion:suggestCategory(hostname)};
  })));
 }
 return result;
}

export async function identifyTargets(targets){const ranges=localRanges();const eligible=targets.filter(t=>{try{const n=ip(t.host);return privateIP(n)&&ranges.some(r=>((n&ip(r.netmask))>>>0)===((ip(r.address)&ip(r.netmask))>>>0))}catch{return false}});const neighbors=process.platform==='win32'?await new Promise(resolve=>execFile('arp',['-a'],{timeout:3000,windowsHide:true},(e,out)=>resolve(e?new Map():parseNeighbors(out)))):new Map();const found=[];for(let i=0;i<eligible.length;i+=8){await Promise.all(eligible.slice(i,i+8).map(async t=>{let hostname=null;try{hostname=(await new Resolver({timeout:800,tries:1}).reverse(t.host))[0]?.slice(0,253)||null}catch{}found.push({host:t.host,hostname,mac:neighbors.get(t.host)||null,suggestion:suggestCategory(hostname)})}))}return found}
