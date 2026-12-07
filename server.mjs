import http from 'node:http';
import https from 'node:https';
import {randomBytes} from 'node:crypto';
import {localRanges,networkChoices,scanHosts,discover,identifyTargets} from './discovery.mjs';
import path from 'node:path';
import {readFile,writeFile,mkdir,rename} from 'node:fs/promises';
import {timingSafeEqual} from 'node:crypto';
import {validate,probe} from './monitor.mjs';
const desktop=process.env.INFRA_DESKTOP==='1',dir=process.env.INFRA_DIR||process.cwd(),token=process.env.INFRA_TOKEN||'';
export const webToken=randomBytes(32).toString('hex');
let scanning=false;
const config=path.join(dir,'config.local.json'),data=path.join(dir,'data');
let demo=process.env.INFRA_DEMO!=='0',targets=[],history=[],current=[],busy=false;
if(desktop||!demo){if(token.length<24)throw Error('Missing local token');try{targets=JSON.parse(await readFile(config,'utf8')).map(validate);demo=false}catch(e){if(!desktop||e.code!=='ENOENT')throw e;demo=true}}
if(targets.length>100)throw Error('Maximum 100 targets');
if(!demo){await mkdir(data,{recursive:true});try{history=JSON.parse(await readFile(path.join(data,'history.json'),'utf8')).slice(-1000)}catch(e){if(e.code!=='ENOENT')throw e}}
async function boundedProbes(list){const results=[];for(let i=0;i<list.length;i+=8)results.push(...await Promise.all(list.slice(i,i+8).map(probe)));return results}
async function tick(){if(busy)return;busy=true;try{current=demo?[{name:'Demo gateway',group:'Demo',status:'online',ms:2},{name:'Demo server',group:'Demo',status:'online',ms:12},{name:'Demo workstation',group:'Demo',status:'offline',ms:null}]:await boundedProbes(targets);history.push({at:new Date().toISOString(),devices:current});history=history.slice(-1000);if(!demo){await mkdir(data,{recursive:true});await writeFile(path.join(data,'history.tmp'),JSON.stringify(history));await rename(path.join(data,'history.tmp'),path.join(data,'history.json'))}}finally{busy=false}}
await tick();const timer=setInterval(()=>tick().catch(console.error),30000);timer.unref();
function authorized(req){const a=Buffer.from(req.headers.authorization||''),b=Buffer.from('Bearer '+token);return (!desktop&&demo)||(token.length>=24&&a.length===b.length&&timingSafeEqual(a,b))}
function viewer(req){const a=Buffer.from(req.headers.authorization||''),b=Buffer.from('Bearer '+webToken);return a.length===b.length&&timingSafeEqual(a,b)}
const assets={'/':'index.html','/app.js':'app.js','/style.css':'style.css'};
async function handler(req,res){res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'");
try{const p=new URL(req.url,'http://127.0.0.1').pathname;
if(p.startsWith('/api/')){if(!authorized(req)&&!(viewer(req)&&req.method==='GET'&&['/api/status','/api/history'].includes(p))){res.writeHead(401).end();return}res.setHeader('Content-Type','application/json');
if(p==='/api/identify'&&desktop&&req.method==='POST'){
 if(scanning){res.writeHead(409).end();return}
 let body='';for await(const chunk of req){body+=chunk;if(body.length>1024){res.writeHead(413).end();return}}
 let options;try{const input=body?JSON.parse(body):{};options={announcements:input.announcements===true&&input.segmentAuthorized===true}}catch{res.writeHead(400).end();return}
 if(scanning){res.writeHead(409).end();return}
 scanning=true;try{return res.end(JSON.stringify(await identifyTargets(targets,options)))}finally{scanning=false}
}
if(p==='/api/networks'&&desktop&&req.method==='GET')return res.end(JSON.stringify(await networkChoices()));
if(p==='/api/discover'&&desktop&&req.method==='POST'){if(scanning){res.writeHead(409).end();return}let body='';for await(const chunk of req){body+=chunk;if(body.length>1024){res.writeHead(413).end();return}}let cidr,options;try{const input=JSON.parse(body);if(input.confirm!==true)throw Error();cidr=input.cidr;const address=typeof input.interfaceAddress==='string'?input.interfaceAddress:null;const scope=address?localRanges().filter(r=>r.address===address):localRanges();scanHosts(cidr,scope);options={interfaceAddress:address,announcements:input.announcements===true&&input.segmentAuthorized===true&&Boolean(address)}}catch{res.writeHead(400).end(JSON.stringify({error:'Faixa inválida ou não autorizada'}));return}if(scanning){res.writeHead(409).end();return}scanning=true;try{return res.end(JSON.stringify(await discover(cidr,options)))}finally{scanning=false}}
if(req.method==='GET'){if(p==='/api/status')return res.end(JSON.stringify({demo,devices:current}));if(p==='/api/history')return res.end(JSON.stringify(history));if(p==='/api/config'&&desktop)return res.end(JSON.stringify(targets));}
if(p==='/api/config'&&desktop&&req.method==='PUT'){if(busy){res.writeHead(409).end(JSON.stringify({error:'Monitor ocupado; tente novamente'}));return}let body='';for await(const chunk of req){body+=chunk;if(body.length>65536){res.writeHead(413).end();return}}let next;try{next=JSON.parse(body);if(!Array.isArray(next)||next.length>100)throw Error();next=next.map(validate)}catch{res.writeHead(400).end(JSON.stringify({error:'Configuração inválida'}));return}
if(busy){res.writeHead(409).end();return}busy=true;try{await writeFile(config+'.tmp',JSON.stringify(next,null,2));await rename(config+'.tmp',config);targets=next;if(demo)history=[];demo=false;current=[]}finally{busy=false}await tick();return res.end(JSON.stringify({ok:true}));}
res.writeHead(404).end();return}
if(req.method!=='GET'){res.writeHead(405).end();return}const file=assets[p];if(!file){res.writeHead(404).end();return}res.setHeader('Content-Type',file.endsWith('.js')?'text/javascript':file.endsWith('.css')?'text/css':'text/html; charset=utf-8');res.end(await readFile(new URL('./public/'+file,import.meta.url)));
}catch(e){console.error(e);if(!res.headersSent)res.writeHead(500);res.end('Internal error')}}
export const server=http.createServer(handler).listen(Number(process.env.INFRA_PORT||8787),'127.0.0.1');
// Optional remote read-only HTTPS viewer, enabled only with explicit local certificate configuration.
export let remoteServer;
if(desktop&&process.env.INFRA_TLS_CERT&&process.env.INFRA_TLS_KEY&&process.env.INFRA_WEB_BIND){
 const bind=process.env.INFRA_WEB_BIND;if(!localRanges().some(r=>r.address===bind))throw Error('Web bind must be a private local interface');
 const options={cert:await readFile(process.env.INFRA_TLS_CERT),key:await readFile(process.env.INFRA_TLS_KEY)};
 remoteServer=https.createServer(options,(req,res)=>{const p=new URL(req.url,'https://localhost').pathname;if(req.method!=='GET'||(p.startsWith('/api/')&&(!viewer(req)||!['/api/status','/api/history'].includes(p)))){res.writeHead(403).end();return}handler(req,res)}).listen(8443,bind);
}
server.on('close',()=>remoteServer?.close());
server.on('close',()=>clearInterval(timer));
