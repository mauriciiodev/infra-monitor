import test from 'node:test';import assert from 'node:assert/strict';
import {parseMdns,parseSsdp,parseOnvif,parseNbns,mdnsQuestion,nbnsQuestion,mergeHints,onvifProbe,queryNetbios,localAnnouncements} from '../local-discovery.mjs';
function name(s){return Buffer.concat([...s.split('.').map(x=>Buffer.concat([Buffer.from([Buffer.byteLength(x)]),Buffer.from(x)])),Buffer.from([0])])}
function rr(owner,type,data){const h=Buffer.alloc(10);h.writeUInt16BE(type);h.writeUInt16BE(1,2);h.writeUInt32BE(120,4);h.writeUInt16BE(data.length,8);return Buffer.concat([name(owner),h,data])}
function packet(records,id=0){const h=Buffer.alloc(12);h.writeUInt16BE(id);h.writeUInt16BE(0x8400,2);h.writeUInt16BE(records.length,6);return Buffer.concat([h,...records])}
test('mDNS correlates advertised service to actual sender and rejects proxy/malformed replies',()=>{
 const instance='office._ipp._tcp.local',target='office.local';
 const buf=packet([rr('_ipp._tcp.local',12,name(instance)),rr(instance,33,Buffer.concat([Buffer.alloc(6),name(target)])),rr(target,1,Buffer.from([192,168,50,12]))]);
 assert.equal(parseMdns(buf,'192.168.50.12')[0].type,'Impressora');
 assert.deepEqual(parseMdns(buf,'192.168.50.13'),[]);
 assert.deepEqual(parseMdns(buf.subarray(0,20),'192.168.50.12'),[]);
 assert.deepEqual(parseMdns(buf,'8.8.8.8'),[]);
 assert.equal(mdnsQuestion('_ipp._tcp.local').readUInt16BE(4),1);
});
test('mDNS pointer loop cannot hang parser',()=>{
 const h=Buffer.alloc(12);h.writeUInt16BE(0x8400,2);h.writeUInt16BE(1,6);
 assert.deepEqual(parseMdns(Buffer.concat([h,Buffer.from([0xc0,12]),Buffer.alloc(10)]),'192.168.50.12'),[]);
});
test('SSDP distinguishes device-specific advertisement from generic root device',()=>{
 assert.equal(parseSsdp('HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://example.invalid/\r\n\r\n')[0].type,'Roteador / Access Point');
 assert.equal(parseSsdp('HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n')[0].type,'Dispositivo multimídia');
 assert.deepEqual(parseSsdp('HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n'),[]);
});
test('ONVIF only accepts correlated camera/encoder ProbeMatches',()=>{
 const id='urn:uuid:test',reply='<d:ProbeMatches><a:RelatesTo>'+id+'</a:RelatesTo><d:Types>dn:NetworkVideoTransmitter</d:Types></d:ProbeMatches>';
 assert.equal(parseOnvif(reply,id)[0].type,'Câmera');
 assert.deepEqual(parseOnvif(reply,'wrong'),[]);
 assert.deepEqual(parseOnvif(reply.replace('NetworkVideoTransmitter','Device'),id),[]);
 assert.ok(onvifProbe(id).includes(Buffer.from(id)));
});
test('NetBIOS checks transaction id, active unique entries and malformed packets',()=>{
 const id=123;const entry=Buffer.alloc(18,0);entry.write('COMPUTER','ascii');entry[15]=0x20;entry.writeUInt16BE(0x0400,16);
 const buf=packet([rr('node',0x21,Buffer.concat([Buffer.from([1]),entry]))],id);
 assert.equal(parseNbns(buf,id)[0].confidence,'Média');
 assert.deepEqual(parseNbns(buf,124),[]);
 entry.writeUInt16BE(0x8400,16);
 assert.deepEqual(parseNbns(packet([rr('node',0x21,Buffer.concat([Buffer.from([1]),entry]))],id),id),[]);
 assert.deepEqual(parseNbns(buf.subarray(0,20),id),[]);
 assert.equal(nbnsQuestion(id).readUInt16BE(0),id);
});
test('public or empty scope produces no network query and duplicate hints are removed',async()=>{
 assert.deepEqual(await queryNetbios('8.8.8.8','192.168.50.12'),[]);
 assert.equal((await localAnnouncements('192.168.50.12',new Set())).size,0);
 const hint={protocol:'SSDP',type:'Impressora',detail:'test',confidence:'Média'};
 assert.equal(mergeHints([hint,hint]).length,1);
});
