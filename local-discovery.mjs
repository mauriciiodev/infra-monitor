import dgram from 'node:dgram';
import {randomBytes,randomUUID} from 'node:crypto';
import {isIP} from 'node:net';

const MDNS_SERVICES=new Map([
 ['_ipp._tcp.local','Impressora'],['_ipps._tcp.local','Impressora'],
 ['_printer._tcp.local','Impressora'],['_pdl-datastream._tcp.local','Impressora'],
 ['_googlecast._tcp.local','Dispositivo multimídia'],['_airplay._tcp.local','Dispositivo multimídia'],
 ['_workstation._tcp.local','Computador']
]);
const MAX_PACKET=8192;
const clean=s=>String(s||'').replace(/[\u0000-\u001f\u007f]/g,'').trim().slice(0,120);
function privateAddress(host){if(isIP(host)!==4)return false;const [a,b]=host.split('.').map(Number);return a===10||a===192&&b===168||a===172&&b>=16&&b<=31}

// DNS name decoder with loop, length and bounds checks (used by mDNS and NBNS).
function nameAt(buf,start){
 let pos=start,next=null,labels=[],visited=new Set(),length=0;
 while(true){
  if(pos>=buf.length||visited.has(pos)||visited.size>=128)throw Error('Invalid DNS name');
  visited.add(pos);const n=buf[pos++];
  if(n===0)return {name:labels.join('.').toLowerCase(),next:next??pos};
  if((n&0xc0)===0xc0){
   if(pos>=buf.length)throw Error('Truncated pointer');
   const target=((n&63)<<8)|buf[pos++];if(next===null)next=pos;pos=target;continue;
  }
  if(n>63||pos+n>buf.length||(length+=n+1)>255)throw Error('Invalid label');
  labels.push(buf.toString('utf8',pos,pos+n));pos+=n;
 }
}
function dnsRecords(buf){
 if(buf.length<12||buf.length>MAX_PACKET)throw Error('Invalid packet');
 const flags=buf.readUInt16BE(2);if(!(flags&0x8000)||(flags&0x0200)||(flags&15))throw Error('Not a complete successful response');
 const questions=buf.readUInt16BE(4),answers=buf.readUInt16BE(6)+buf.readUInt16BE(8)+buf.readUInt16BE(10);
 if(questions>32||answers>128)throw Error('Excessive DNS records');
 let p=12;const records=[];
 for(let i=0;i<questions;i++){p=nameAt(buf,p).next+4;if(p>buf.length)throw Error('Truncated question')}
 for(let i=0;i<answers;i++){
  const n=nameAt(buf,p);p=n.next;if(p+10>buf.length)throw Error('Truncated RR');
  const type=buf.readUInt16BE(p),klass=buf.readUInt16BE(p+2)&0x7fff,size=buf.readUInt16BE(p+8);p+=10;
  if(p+size>buf.length)throw Error('Truncated RDATA');
  records.push({name:n.name,type,klass,start:p,size});p+=size;
 }
 return records;
}
function encodeName(name){return Buffer.concat([...name.split('.').map(s=>{const b=Buffer.from(s,'ascii');return Buffer.concat([Buffer.from([b.length]),b])}),Buffer.from([0])])}
export function mdnsQuestion(service){
 if(!MDNS_SERVICES.has(service))throw Error('Unknown service');
 const header=Buffer.alloc(12);header.writeUInt16BE(1,4);
 return Buffer.concat([header,encodeName(service),Buffer.from([0,12,0x80,1])]);
}
export function parseMdns(buf,source){
 try{
  if(!privateAddress(source))return [];
  const records=dnsRecords(buf).filter(r=>r.klass===1),addresses=new Set(),services=new Map(),hints=[];
  for(const r of records)if(r.type===1&&r.size===4&&Array.from(buf.subarray(r.start,r.start+4)).join('.')===source)addresses.add(r.name);
  for(const r of records)if(r.type===33&&r.size>6){
   const target=nameAt(buf,r.start+6);if(target.next>r.start+r.size)continue;
   if(addresses.has(target.name))services.set(r.name,target.name);
  }
  // Require PTR -> SRV -> A matching the sender, so a proxy's advertised
  // device does not get assigned to the proxy itself.
  for(const r of records)if(r.type===12&&MDNS_SERVICES.has(r.name)){
   const instance=nameAt(buf,r.start);if(instance.next>r.start+r.size||!services.has(instance.name))continue;
   const type=MDNS_SERVICES.get(r.name);
   hints.push({type,protocol:'mDNS',detail:'Serviço anunciado: '+r.name,confidence:type==='Computador'?'Baixa':'Média'});
  }
  return hints;
 }catch{return []}
}
export function parseSsdp(text){
 const s=String(text);if(s.length>MAX_PACKET||!/^HTTP\/1\.[01] 200\b/i.test(s))return [];
 const headers=new Map();
 for(const line of s.split(/\r?\n/).slice(1)){const k=line.indexOf(':');if(k>0)headers.set(line.slice(0,k).toLowerCase().trim(),line.slice(k+1).trim())}
 const st=headers.get('st')||'';
 // Never follow LOCATION or use a device-provided URL.
 if(/^urn:schemas-upnp-org:device:InternetGatewayDevice:\d+$/i.test(st))return [{type:'Roteador / Access Point',protocol:'SSDP',detail:'InternetGatewayDevice',confidence:'Média'}];
 if(/^urn:schemas-upnp-org:device:(?:DigitalSecurityCamera|NetworkCamera):\d+$/i.test(st))return [{type:'Câmera',protocol:'SSDP',detail:'Dispositivo de vídeo anunciado',confidence:'Média'}];
 if(/^urn:schemas-upnp-org:device:(?:MediaRenderer|MediaServer):\d+$/i.test(st))return [{type:'Dispositivo multimídia',protocol:'SSDP',detail:clean(st),confidence:'Média'}];
 if(/^urn:schemas-upnp-org:device:Printer:\d+$/i.test(st))return [{type:'Impressora',protocol:'SSDP',detail:'Impressora anunciada',confidence:'Média'}];
 return [];
}
export function onvifProbe(id){
 return Buffer.from('<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><s:Header><a:MessageID>'+id+'</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action></s:Header><s:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></s:Body></s:Envelope>','utf8');
}
export function parseOnvif(text,id){
 const s=String(text);if(s.length>MAX_PACKET||!id)return [];
 if(!/<(?:[\w.-]+:)?ProbeMatches(?:\s|>)/i.test(s))return [];
 const related=s.match(/<(?:[\w.-]+:)?RelatesTo(?:\s[^>]*)?>([^<]+)<\/(?:[\w.-]+:)?RelatesTo\s*>/i);
 if(!related||related[1].trim()!==id)return [];
 const types=s.match(/<(?:[\w.-]+:)?Types(?:\s[^>]*)?>([^<]+)<\/(?:[\w.-]+:)?Types\s*>/i)?.[1]||'';
 const scopes=s.match(/<(?:[\w.-]+:)?Scopes(?:\s[^>]*)?>([^<]+)<\/(?:[\w.-]+:)?Scopes\s*>/i)?.[1]||'';
 if(!/(?:^|\s)(?:[\w.-]+:)?NetworkVideoTransmitter(?:\s|$)/i.test(types)&&!/(?:^|\s)onvif:\/\/www\.onvif\.org\/type\/video_encoder(?:\s|$)/i.test(scopes))return [];
 // Do not connect to advertised XAddrs or access video streams.
 return [{type:'Câmera',protocol:'ONVIF',detail:'Transmissor de vídeo ONVIF (câmera ou encoder)',confidence:'Média'}];
}
export function nbnsQuestion(id){
 const header=Buffer.alloc(12);header.writeUInt16BE(id,0);header.writeUInt16BE(1,4);
 const encoded=Buffer.alloc(32,65);encoded[0]=67;encoded[1]=75; // wildcard "*" followed by zeros
 return Buffer.concat([header,Buffer.from([32]),encoded,Buffer.from([0,0,0x21,0,1])]);
}
export function parseNbns(buf,id){
 try{
  if(buf.length<12||buf.readUInt16BE(0)!==id)return [];
  const result=[];
  for(const r of dnsRecords(buf))if(r.type===0x21&&r.klass===1&&r.size>=1){
   const count=buf[r.start];if(count>64||1+count*18>r.size)continue;
   let workstation=false,fileServer=false;
   for(let i=0;i<count;i++){
    const at=r.start+1+i*18,suffix=buf[at+15],flags=buf.readUInt16BE(at+16);
    if(flags&0x8000||!(flags&0x0400))continue; // ignore group/inactive entries
    if(suffix===0)workstation=true;if(suffix===0x20)fileServer=true;
   }
   if(workstation||fileServer)result.push({type:'Computador',protocol:'NetBIOS',detail:fileServer?'Serviço de arquivos NetBIOS (pode ser NAS)':'Nome de estação NetBIOS',confidence:fileServer?'Média':'Baixa'});
  }
  return result;
 }catch{return []}
}
export function mergeHints(hints=[]){
 const safe=hints.filter(h=>h&&['mDNS','SSDP','ONVIF','NetBIOS'].includes(h.protocol)&&typeof h.type==='string'&&typeof h.detail==='string');
 const unique=new Map(safe.map(h=>[h.protocol+'|'+h.type+'|'+h.detail,h]));
 return [...unique.values()].slice(0,12);
}
export function queryNetbios(host,localAddress){
 if(!privateAddress(host)||!privateAddress(localAddress))return Promise.resolve([]);
 return new Promise(resolve=>{
  let socket,timer,done=false;const id=randomBytes(2).readUInt16BE(0);
  const finish=hints=>{if(done)return;done=true;clearTimeout(timer);try{socket?.close()}catch{}resolve(hints)};
  try{
   socket=dgram.createSocket('udp4');
   timer=setTimeout(()=>finish([]),950);
   socket.on('error',()=>finish([]));
   socket.on('message',(msg,remote)=>{if(remote.address!==host||remote.port!==137)return;const hints=parseNbns(msg,id);if(hints.length)finish(hints)});
   socket.bind(0,localAddress,()=>{if(!done)socket.send(nbnsQuestion(id),137,host,e=>{if(e)finish([])})});
  }catch{finish([])}
 });
}
// Explicitly enabled by the user for a fully authorized link-local segment.
// One bounded discovery round, no credentials, no URL following, no camera streams.
// Only record responses from the set of already authorized local IPv4 targets.
export function localAnnouncements(localAddress,allowed){
 if(!privateAddress(localAddress)||!allowed.size||allowed.size>256)return Promise.resolve(new Map());
 return new Promise(resolve=>{
  const result=new Map(),id='urn:uuid:'+randomUUID();let socket,timer,done=false,received=0;
  const finish=()=>{if(done)return;done=true;clearTimeout(timer);try{socket?.close()}catch{}resolve(result)};
  try{
   socket=dgram.createSocket('udp4');
   timer=setTimeout(finish,2600);
   socket.on('error',finish);
   socket.on('message',(msg,remote)=>{
    if(done||!allowed.has(remote.address)||!privateAddress(remote.address)||msg.length>MAX_PACKET||++received>1024)return;
    let hints=[];
    if(remote.port===5353)hints=parseMdns(msg,remote.address);
    else if(/^HTTP\/1\.[01] 200\b/i.test(msg.toString('utf8',0,16)))hints=parseSsdp(msg.toString('utf8'));
    else hints=parseOnvif(msg.toString('utf8'),id);
    if(hints.length)result.set(remote.address,mergeHints([...(result.get(remote.address)||[]),...hints]));
   });
   socket.bind(0,localAddress,()=>{
    if(done)return;
    try{
     socket.setMulticastInterface(localAddress);socket.setMulticastTTL(1);
     const send=(data,port,group)=>socket.send(data,port,group,()=>{});
     for(const service of MDNS_SERVICES.keys())send(mdnsQuestion(service),5353,'224.0.0.251');
     send(Buffer.from('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n','ascii'),1900,'239.255.255.250');
     send(onvifProbe(id),3702,'239.255.255.250');
    }catch{finish()}
   });
  }catch{finish()}
 });
}
