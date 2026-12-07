import test from 'node:test';import assert from 'node:assert/strict';import {scanHosts} from '../discovery.mjs';
const ranges=[{address:'192.168.50.2',netmask:'255.255.255.0'}];
test('bounded private subnet',()=>{assert.equal(scanHosts('192.168.50.0/24',ranges).length,254);assert.deepEqual(scanHosts('192.168.50.0/30',ranges),['192.168.50.1','192.168.50.2'])});
test('reject broader or unrelated networks',()=>{for(const x of ['192.168.50.0/16','192.168.51.0/24','8.8.8.0/24','192.168.50.0/32'])assert.throws(()=>scanHosts(x,ranges))});
