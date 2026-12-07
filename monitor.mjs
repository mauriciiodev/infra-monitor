import net from 'node:net';
import {execFile} from 'node:child_process';
import {performance} from 'node:perf_hooks';
export function validate(t){
 if(!t || typeof t.name!=='string'||!t.name.trim()||t.name.length>100||!['tcp','http','icmp'].includes(t.type)) throw Error('Invalid target');
 if(typeof t.host!=='string'||!/^[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}$/.test(t.host)) throw Error('Invalid host');
 if(t.type!=='icmp'&&(!Number.isInteger(t.port)||t.port<1||t.port>65535)) throw Error('Invalid port');
 return t;
}
export function parsePing(output,windows=false){
 const lines=String(output).split(/\r?\n/);
 for(const line of lines){
  if(windows&&!/TTL\s*=\s*\d+/i.test(line))continue;
  if(!windows&&!/icmp_seq[=\s]/i.test(line))continue;
  const m=line.match(/(?:time|tempo|temps|zeit|tiempo)\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*ms/i);
  if(m)return {ok:true,ms:m[1]==='<'?0.5:Number(m[2].replace(',','.'))};
  return {ok:true,ms:null};
 }
 return {ok:false,ms:null};
}
export async function probe(t){
 validate(t);const start=performance.now();let ok=false,icmpMs=null;
 try{
 if(t.type==='tcp') ok=await new Promise(resolve=>{const s=net.createConnection({host:t.host,port:t.port});const done=v=>{s.destroy();resolve(v)};s.setTimeout(3000);s.once('connect',()=>done(true));s.once('error',()=>done(false));s.once('timeout',()=>done(false));});
 if(t.type==='http'){const host=t.host.includes(':')?'['+t.host+']':t.host;const r=await fetch('http://'+host+':'+t.port+'/',{redirect:'manual',signal:AbortSignal.timeout(3000)});ok=r.status>=200&&r.status<400;await r.body?.cancel();}
 if(t.type==='icmp'){const windows=process.platform==='win32';const result=await new Promise(resolve=>execFile('ping',windows?['-n','1','-w','2000',t.host]:['-c','1','-W','2',t.host],{timeout:5000,windowsHide:true},(e,out)=>resolve(parsePing(out,windows))));ok=result.ok;icmpMs=result.ms;}
 }catch{}
 const ms=ok?(t.type==='icmp'?icmpMs:Math.round(performance.now()-start)):null;
 return {host:t.host,name:t.name,group:t.group||'Default',type:t.type,manualCategory:t.manualCategory||null,suggestion:t.suggestion||'Não identificado',confidence:t.confidence||'Insuficiente',status:!ok?'offline':ms>150?'unstable':'online',ms,at:new Date().toISOString()};
}
