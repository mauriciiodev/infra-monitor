import http from 'node:http';
import {readFile,writeFile,mkdir,rename} from 'node:fs/promises';
import {timingSafeEqual} from 'node:crypto';
import {validate,probe} from './monitor.mjs';
const demo=process.env.INFRA_DEMO!=='0';
const token=process.env.INFRA_TOKEN||'';
if(!demo&&token.length<24) throw Error('Set INFRA_TOKEN (24+ characters)');
const targets=demo?[]:JSON.parse(await readFile('config.local.json','utf8')).map(validate);
if(targets.length>100)throw Error('Maximum 100 targets');
let history=[],current=[],busy=false;
if(!demo){await mkdir('data',{recursive:true});try{history=JSON.parse(await readFile('data/history.json','utf8')).slice(-1000)}catch(e){if(e.code!=='ENOENT')throw e}}
async function tick(){if(busy)return;busy=true;try{
 current=demo?[{name:'Demo gateway',group:'Demo',status:'online',ms:2},{name:'Demo server',group:'Demo',status:'online',ms:12},{name:'Demo workstation',group:'Demo',status:'offline',ms:null}]:await Promise.all(targets.map(probe));
 history.push({at:new Date().toISOString(),devices:current});history=history.slice(-1000);
 if(!demo){await writeFile('data/history.tmp',JSON.stringify(history));await rename('data/history.tmp','data/history.json')}
 }finally{busy=false}}
await tick();setInterval(()=>tick().catch(console.error),30000);
function authorized(req){const a=Buffer.from(req.headers.authorization||''),b=Buffer.from('Bearer '+token);return demo||(a.length===b.length&&timingSafeEqual(a,b))}
const assets={'/':'index.html','/app.js':'app.js','/style.css':'style.css'};
http.createServer(async(req,res)=>{res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'");
 try{if(req.method!=='GET'){res.writeHead(405).end();return}
 if(req.url==='/api/status'||req.url==='/api/history'){if(!authorized(req)){res.writeHead(401).end();return}res.setHeader('Content-Type','application/json');res.end(JSON.stringify(req.url==='/api/status'?{demo,devices:current}:history));return}
 const file=assets[req.url];if(!file){res.writeHead(404).end();return}
 res.setHeader('Content-Type',file.endsWith('.js')?'text/javascript':file.endsWith('.css')?'text/css':'text/html; charset=utf-8');res.end(await readFile(new URL('./public/'+file,import.meta.url)));
 }catch{res.writeHead(500).end('Internal error')}}).listen(8787,'127.0.0.1',()=>console.log('Infra Monitor: http://127.0.0.1:8787'));
