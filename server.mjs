import http from 'node:http';
import path from 'node:path';
import {readFile,writeFile,mkdir,rename} from 'node:fs/promises';
import {timingSafeEqual} from 'node:crypto';
import {validate,probe} from './monitor.mjs';
const desktop=process.env.INFRA_DESKTOP==='1',dir=process.env.INFRA_DIR||process.cwd(),token=process.env.INFRA_TOKEN||'';
const config=path.join(dir,'config.local.json'),data=path.join(dir,'data');
let demo=process.env.INFRA_DEMO!=='0',targets=[],history=[],current=[],busy=false;
if(desktop||!demo){if(token.length<24)throw Error('Missing local token');try{targets=JSON.parse(await readFile(config,'utf8')).map(validate);demo=false}catch(e){if(!desktop||e.code!=='ENOENT')throw e;demo=true}}
if(targets.length>100)throw Error('Maximum 100 targets');
if(!demo){await mkdir(data,{recursive:true});try{history=JSON.parse(await readFile(path.join(data,'history.json'),'utf8')).slice(-1000)}catch(e){if(e.code!=='ENOENT')throw e}}
async function tick(){if(busy)return;busy=true;try{current=demo?[{name:'Demo gateway',group:'Demo',status:'online',ms:2},{name:'Demo server',group:'Demo',status:'online',ms:12},{name:'Demo workstation',group:'Demo',status:'offline',ms:null}]:await Promise.all(targets.map(probe));history.push({at:new Date().toISOString(),devices:current});history=history.slice(-1000);if(!demo){await mkdir(data,{recursive:true});await writeFile(path.join(data,'history.tmp'),JSON.stringify(history));await rename(path.join(data,'history.tmp'),path.join(data,'history.json'))}}finally{busy=false}}
await tick();const timer=setInterval(()=>tick().catch(console.error),30000);timer.unref();
function authorized(req){const a=Buffer.from(req.headers.authorization||''),b=Buffer.from('Bearer '+token);return (!desktop&&demo)||(token.length>=24&&a.length===b.length&&timingSafeEqual(a,b))}
const assets={'/':'index.html','/app.js':'app.js','/style.css':'style.css'};
export const server=http.createServer(async(req,res)=>{res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'");
try{const p=new URL(req.url,'http://127.0.0.1').pathname;
if(p.startsWith('/api/')){if(!authorized(req)){res.writeHead(401).end();return}res.setHeader('Content-Type','application/json');
if(req.method==='GET'){if(p==='/api/status')return res.end(JSON.stringify({demo,devices:current}));if(p==='/api/history')return res.end(JSON.stringify(history));if(p==='/api/config'&&desktop)return res.end(JSON.stringify(targets));}
if(p==='/api/config'&&desktop&&req.method==='PUT'){if(busy){res.writeHead(409).end(JSON.stringify({error:'Monitor ocupado; tente novamente'}));return}let body='';for await(const chunk of req){body+=chunk;if(body.length>65536){res.writeHead(413).end();return}}let next;try{next=JSON.parse(body);if(!Array.isArray(next)||next.length>100)throw Error();next=next.map(validate)}catch{res.writeHead(400).end(JSON.stringify({error:'Configuração inválida'}));return}
if(busy){res.writeHead(409).end();return}busy=true;try{await writeFile(config+'.tmp',JSON.stringify(next,null,2));await rename(config+'.tmp',config);targets=next;if(demo)history=[];demo=false;current=[]}finally{busy=false}await tick();return res.end(JSON.stringify({ok:true}));}
res.writeHead(404).end();return}
if(req.method!=='GET'){res.writeHead(405).end();return}const file=assets[p];if(!file){res.writeHead(404).end();return}res.setHeader('Content-Type',file.endsWith('.js')?'text/javascript':file.endsWith('.css')?'text/css':'text/html; charset=utf-8');res.end(await readFile(new URL('./public/'+file,import.meta.url)));
}catch(e){console.error(e);if(!res.headersSent)res.writeHead(500);res.end('Internal error')}}).listen(Number(process.env.INFRA_PORT||8787),'127.0.0.1');
server.on('close',()=>clearInterval(timer));
