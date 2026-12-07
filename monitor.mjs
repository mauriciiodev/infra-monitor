import net from 'node:net';
import {execFile} from 'node:child_process';
import {performance} from 'node:perf_hooks';
export function validate(t){
 if(!t || typeof t.name!=='string'||!t.name.trim()||t.name.length>100||!['tcp','http','icmp'].includes(t.type)) throw Error('Invalid target');
 if(typeof t.host!=='string'||!/^[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}$/.test(t.host)) throw Error('Invalid host');
 if(t.type!=='icmp'&&(!Number.isInteger(t.port)||t.port<1||t.port>65535)) throw Error('Invalid port');
 return t;
}
export async function probe(t){
 validate(t);const start=performance.now();let ok=false;
 try{
 if(t.type==='tcp') ok=await new Promise(resolve=>{const s=net.createConnection({host:t.host,port:t.port});const done=v=>{s.destroy();resolve(v)};s.setTimeout(3000);s.once('connect',()=>done(true));s.once('error',()=>done(false));s.once('timeout',()=>done(false));});
 if(t.type==='http'){const host=t.host.includes(':')?'['+t.host+']':t.host;const r=await fetch('http://'+host+':'+t.port+'/',{redirect:'manual',signal:AbortSignal.timeout(3000)});ok=r.status>=200&&r.status<400;await r.body?.cancel();}
 if(t.type==='icmp') ok=await new Promise(resolve=>execFile('ping',process.platform==='win32'?['-n','1','-w','2000',t.host]:['-c','1','-W','2',t.host],{timeout:4000},e=>resolve(!e)));
 }catch{}
 const ms=ok?Math.round(performance.now()-start):null;
 return {name:t.name,group:t.group||'Default',type:t.type,status:!ok?'offline':ms>150?'unstable':'online',ms,at:new Date().toISOString()};
}
