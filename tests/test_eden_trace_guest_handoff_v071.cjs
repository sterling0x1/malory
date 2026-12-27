/** The retired ARM64 guest panel (NativeARM64Panel, unmounted since v0.6.17) was removed in 0.9.4-alpha.21 together
 * with the tests that drove it through a harness; the live Eden debugger has its own tests. It must not come back
 * as dead code or be mounted by the Tools debugger. */
const assert = require('node:assert/strict');
const src = require('./ui_source.cjs')();
assert(!src.includes('function NativeARM64Panel'), 'retired panel stays removed');
assert(!src.includes('NativeARM64Panel,{page:debugPage'), 'the old guest UI must not be mounted by the live Tools debugger');
assert(!src.includes("callable('malory_eden_native_arm64')"), 'its private backend hooks are gone too');
console.log('PASS retired ARM64 guest panel stays removed');
