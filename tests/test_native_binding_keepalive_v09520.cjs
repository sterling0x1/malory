const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {createShell}=require('./bench_harness.cjs');
(async()=>{
 const s=createShell({backend:{auto_select_game_process:()=>{throw new Error('must not ask the backend while Find owns the process');}}});
 const {globalState:state,$globalState:api}=s.engine;
 state.game={appid:70,gameid:'70'};state.process=null;state.unifiedNativePid=0;
 api.adoptUnifiedProcess({PID:39206,Comm:'shadps4'},70);
 state.process=null;                                  // legacy state lost (e.g. remount); Find still owns the PID
 assert.equal(await api.autoSelectGameProcess(),true);
 assert(!s.calls.some(c=>c.name==='auto_select_game_process'),'background auto-select must not reach the backend');
 const index=fs.readFileSync(path.join(__dirname,'..','ui','src','index.tsx'),'utf8');
 assert(/Number\(n\.unAppID\) === current/.test(index),'lifetime end only clears the current game');
 const find=fs.readFileSync(path.join(__dirname,'..','ui','src','unified-find.js'),'utf8');
 assert(/!token \|\| !appid \|\| boundAppid === appid/.test(find),'appid 0 does not release the binding');
 console.log('PASS Find binding survives background auto-select, other apps ending and a missing AppID');
})().catch(e=>{console.error(e);process.exitCode=1});
