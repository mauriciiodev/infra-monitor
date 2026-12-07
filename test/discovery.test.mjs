import test from 'node:test';import assert from 'node:assert/strict';import {scanHosts,parseNeighbors,suggestCategory,classifyDevice} from '../discovery.mjs';
const ranges=[{address:'192.168.50.2',netmask:'255.255.255.0'}];
test('bounded private subnet',()=>{assert.equal(scanHosts('192.168.50.0/24',ranges).length,254);assert.deepEqual(scanHosts('192.168.50.0/30',ranges),['192.168.50.1','192.168.50.2'])});
test('reject broader or unrelated networks',()=>{for(const x of ['192.168.50.0/16','192.168.51.0/24','8.8.8.0/24','192.168.50.0/32'])assert.throws(()=>scanHosts(x,ranges))});
test('ARP parsing and tentative hostname classification',()=>{assert.equal(parseNeighbors('  192.168.50.2  00-11-22-33-44-55 dynamic').get('192.168.50.2'),'00:11:22:33:44:55');assert.equal(suggestCategory('camera-01'),'Câmera (sugestão)');assert.equal(suggestCategory(null),'Não identificado')});
test('fingerprint classifies common camera services',()=>{assert.equal(classifyDevice(null,[80,554]).suggestion,'Câmera');assert.equal(classifyDevice(null,[37777]).confidence,'Alta')});
test('fingerprint classifies common router and access point services',()=>{assert.equal(classifyDevice(null,[80,8291]).suggestion,'Roteador / Access Point');assert.equal(classifyDevice(null,[53,443]).confidence,'Média')});
test('fingerprint classifies Windows computers and printers',()=>{assert.equal(classifyDevice(null,[445,3389]).suggestion,'Computador');assert.equal(classifyDevice(null,[9100]).suggestion,'Impressora')});
test('does not guess from generic web ports alone',()=>{assert.equal(classifyDevice(null,[80,443]).suggestion,'Não identificado')});
