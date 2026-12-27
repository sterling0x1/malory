/** Validate decimal register display in the distributed Game Mode bundle. */
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const code=require('./ui_source.cjs')();
const start=code.indexOf('const formatArm64Register =');
const end=code.indexOf('\nconst ask =',start);
assert(start>0&&end>start,'distributed register formatter is present');
const ctx={};
vm.runInNewContext(code.slice(start,end)+'\nthis.format=formatArm64Register;',ctx);
const format=ctx.format;
assert.equal(format('X8','0x00000000000B739D'), '0x00000000000B739D · W8 dec 750493');
assert.equal(format('X8','0xFFFFFFFF00000009'), '0xFFFFFFFF00000009 · W8 dec 9');
assert.equal(format('X8','0xFFFFFFFFFFFFFFFF'), '0xFFFFFFFFFFFFFFFF · W8 dec 4294967295');
assert.equal(format('X30','0xA'), '0xA · W30 dec 10');
assert.equal(format('PC','0x1234'),'0x1234');
assert.equal(format('X8','unavailable'),'unavailable');
assert(!code.includes('jpRegisterNames'),'redundant quick register grid removed');
assert(code.includes('registerDisplay({registers:Object.entries(capturedGuestRegisters)'),
  'captured ARM64 registers render through the shared paged viewer');
assert(code.includes('formatArm64Register(k,v)'),'live paused register readers use decimal formatter');
assert(code.includes('formatArm64Register(key,value)'),'captured and copied snapshots use formatter');
console.log('PASS unsigned low-32 W register decimal and consolidated snapshot');
