import test from 'node:test';import assert from 'node:assert/strict';import {scanHosts,parseNeighbors,suggestCategory,classifyDevice,macInfo,parseGateways,enrichFingerprints,describeRanges,parseDefaultRoutes,extractTitle,announcementGroups} from '../discovery.mjs';
const ranges=[{address:'192.168.50.2',netmask:'255.255.255.0'}];
test('bounded private subnet',()=>{assert.equal(scanHosts('192.168.50.0/24',ranges).length,254);assert.deepEqual(scanHosts('192.168.50.0/30',ranges),['192.168.50.1','192.168.50.2'])});
test('reject broader or unrelated networks',()=>{for(const x of ['192.168.50.0/16','192.168.51.0/24','8.8.8.0/24','192.168.50.0/32'])assert.throws(()=>scanHosts(x,ranges))});
test('ARP parsing and tentative hostname classification',()=>{assert.equal(parseNeighbors('  192.168.50.2  00-11-22-33-44-55 dynamic').get('192.168.50.2'),'00:11:22:33:44:55');assert.equal(suggestCategory('camera-01'),'Câmera (sugestão)');assert.equal(suggestCategory(null),'Não identificado')});
test('fingerprint classifies common camera services',()=>{assert.equal(classifyDevice(null,[80,554]).suggestion,'Câmera');assert.equal(classifyDevice(null,[37777]).confidence,'Média')});
test('fingerprint classifies common router and access point services',()=>{assert.equal(classifyDevice(null,[80,8291]).suggestion,'Roteador / Access Point');assert.equal(classifyDevice(null,[53,443]).confidence,'Média')});
test('fingerprint classifies Windows computers and printers',()=>{assert.equal(classifyDevice(null,[445,3389]).suggestion,'Computador');assert.equal(classifyDevice(null,[9100]).suggestion,'Impressora')});
test('does not guess from generic web ports alone',()=>{assert.equal(classifyDevice(null,[80,443]).suggestion,'Não identificado')});

test('virtual Docker gateway DNS is not a physical router',()=>{assert.equal(classifyDevice('gateway.docker.internal',[80,443]).suggestion,'Não identificado');assert.equal(classifyDevice('gateway.docker.internal',[],{isLocal:true}).suggestion,'Computador')});
test('DNS alone is tentative and conflicting evidence remains unknown',()=>{assert.equal(classifyDevice('camera-01').confidence,'Média');assert.equal(classifyDevice('camera-01',[445,3389]).suggestion,'Não identificado');assert.equal(classifyDevice(null,[554,445,3389]).suggestion,'Não identificado')});
test('generic web and SSH services do not identify hardware',()=>{assert.equal(classifyDevice(null,[22,80,8000]).suggestion,'Não identificado')});
test('PC hostname and remote desktop are computer hints',()=>{assert.equal(classifyDevice('pc-suporte',[3389]).suggestion,'Computador');assert.equal(classifyDevice(null,[3389]).confidence,'Média')});

test('Windows gateway configuration is evidence of network role',()=>{
 assert.deepEqual([...parseGateways('192.168.50.1\r\n10.0.0.1\r\n0.0.0.0\r\n8.8.8.8\r\ninvalid')],['192.168.50.1','10.0.0.1']);
 assert.equal(classifyDevice(null,[],{isGateway:true}).suggestion,'Roteador / Access Point');
});
test('MAC vendor lookup skips local and shared addresses',()=>{
 const lookup=()=> 'Hikvision';
 assert.equal(macInfo('02:11:22:33:44:55',{lookup}).vendor,null);
 assert.equal(macInfo('00:11:22:33:44:55',{lookup,shared:true}).vendor,null);
 assert.equal(macInfo('00:11:22:33:44:55',{lookup}).vendor,'Hikvision');
 assert.equal(classifyDevice(null,[],{vendor:'Hikvision'}).confidence,'Baixa');
 assert.equal(classifyDevice(null,[],{vendor:'Intel Corporation'}).suggestion,'Não identificado');
});
test('duplicate MAC is not manufacturer evidence',()=>{
 const found=[{host:'192.168.50.2',hostname:null,isLocal:false,openPorts:[80]},{host:'192.168.50.3',hostname:null,isLocal:false,openPorts:[]}];
 const neighbors=new Map(found.map(f=>[f.host,'00:11:22:33:44:55']));
 const result=enrichFingerprints(found,neighbors,new Set());
 assert.ok(result.every(f=>f.suggestion==='Não identificado'&&f.evidence.some(e=>e.includes('MAC compartilhado'))));
});
test('installed offline OUI database resolves known global prefix',()=>{
 const info=macInfo('00:50:56:12:34:56');
 assert.match(info.vendor||'',/VMware/i);
});

test('real /20 subnet and virtual interface are distinguished',()=>{
 const ranges=describeRanges({'vEthernet (Default Switch)':[ {family:'IPv4',internal:false,address:'172.22.192.1',netmask:'255.255.240.0'}], Ethernet:[{family:'IPv4',internal:false,address:'172.20.2.123',netmask:'255.255.240.0'}]});
 assert.equal(ranges[0].name,'Ethernet');
 assert.equal(ranges[0].cidr,'172.20.0.0/20');
 assert.equal(ranges[0].blocks.length,16);
 assert.equal(ranges[0].suggested,'172.20.2.0/24');
 assert.equal(ranges[1].virtual,true);
 const actual=scanHosts('172.20.2.0/24',ranges);
 assert.equal(actual.length,256);
 assert.equal(actual[0],'172.20.2.0');
 assert.equal(actual.at(-1),'172.20.2.255');
 assert.equal(scanHosts('172.20.0.0/24',ranges)[0],'172.20.0.1');
 assert.equal(scanHosts('172.20.15.0/24',ranges).at(-1),'172.20.15.254');
 assert.throws(()=>scanHosts('172.20.16.0/24',ranges));
 assert.throws(()=>scanHosts('172.20.0.0/20',ranges));
 assert.throws(()=>scanHosts('192.168.1.0/24',ranges));
});
test('small subnets and malformed masks do not expand scope',()=>{
 const ranges=describeRanges({Ethernet:[{family:'IPv4',address:'192.168.50.2',netmask:'255.255.255.252'}],bad:[{family:'IPv4',address:'10.1.2.3',netmask:'255.0.255.0'}]});
 assert.equal(ranges.length,1);
 assert.deepEqual(ranges[0].blocks,['192.168.50.0/30']);
 assert.throws(()=>scanHosts('192.168.50.0/24',ranges));
});

test('localized Windows default route and RouterBOARD manufacturer',()=>{
 assert.deepEqual([...parseDefaultRoutes('  0.0.0.0  0.0.0.0  172.20.0.1  172.20.2.123  25\r\n  172.20.0.0  255.255.240.0  No vínculo  172.20.2.123  281')],['172.20.0.1']);
 assert.equal(classifyDevice(null,[],{vendor:'Routerboard.com'}).suggestion,'Roteador / Access Point');
 assert.equal(classifyDevice(null,[],{isGateway:true}).confidence,'Alta');
});
test('only product-specific web hints classify; conflicting signals are unknown',()=>{
 assert.equal(extractTitle('<html><title> MikroTik RouterOS </title></html>'),'MikroTik RouterOS');
 assert.equal(classifyDevice(null,[80],{webTitles:['MikroTik RouterOS']}).suggestion,'Roteador / Access Point');
 assert.equal(classifyDevice(null,[80],{webTitles:['Hikvision IP Camera']}).suggestion,'Câmera');
 assert.equal(classifyDevice(null,[80],{webTitles:['Login']}).suggestion,'Não identificado');
 assert.equal(classifyDevice(null,[80,445,3389],{webTitles:['IP Camera']}).suggestion,'Não identificado');
});

test('service announcements improve identification and conflicts remain unresolved',()=>{
 const camera={type:'Câmera',protocol:'ONVIF',detail:'Transmissor de vídeo',confidence:'Média'};
 const printer={type:'Impressora',protocol:'mDNS',detail:'IPP',confidence:'Média'};
 assert.equal(classifyDevice(null,[],{announcements:[camera]}).suggestion,'Câmera');
 assert.equal(classifyDevice(null,[],{announcements:[camera]}).confidence,'Média');
 assert.equal(classifyDevice(null,[],{announcements:[camera],vendor:'Hikvision'}).confidence,'Alta');
 assert.equal(classifyDevice(null,[445,3389],{announcements:[camera]}).suggestion,'Não identificado');
 assert.equal(classifyDevice(null,[],{announcements:[camera,printer]}).suggestion,'Não identificado');
});
test('multicast association stays on explicitly scoped local interfaces',()=>{
 const local=[{address:'192.168.50.12',netmask:'255.255.255.0',virtual:false},{address:'10.10.10.2',netmask:'255.255.255.0',virtual:true}];
 const hosts=['192.168.50.20','10.10.10.3','192.168.51.10','8.8.8.8'];
 assert.deepEqual([...announcementGroups(hosts,local).entries()].map(([a,h])=>[a,[...h]]),[['192.168.50.12',['192.168.50.20']]]);
 assert.deepEqual([...announcementGroups(hosts,local,'10.10.10.2').entries()].map(([a,h])=>[a,[...h]]),[['10.10.10.2',['10.10.10.3']]]);
});
