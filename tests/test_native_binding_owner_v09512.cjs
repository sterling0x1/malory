const assert=require('node:assert/strict');
const {createShell}=require('./bench_harness.cjs');
(async()=>{
 const replies=[];
 const s=createShell({backend:{auto_select_game_process:()=>new Promise(resolve=>replies.push(resolve))}});
 const {globalState:state,$globalState:api}=s.engine;
 state.game={appid:70,gameid:'70'};state.process=null;state.unifiedNativePid=0;
 const pending=api.autoSelectGameProcess();
 api.adoptUnifiedProcess({PID:5594,Comm:'deadcells'},70);
 const resetsBefore=s.calls.filter(c=>c.name==='reset_scan').length;
 for(const resolve of replies)resolve({PID:5382,Comm:'steam-runtime-l'});
 await pending;
 assert.equal(state.process.PID,5594,'late legacy auto selection cannot replace explicit executable');
 api.resetScan();
 assert.equal(s.calls.filter(c=>c.name==='reset_scan').length,resetsBefore,'legacy reset cannot revoke the shared binding');
 api.setGame({appid:71,gameid:'71'});
 assert(!state.unifiedNativePid,'actual game change clears ownership');
 console.log('PASS delayed auto-selection and legacy reset preserve shared native binding; real game change releases it');
})().catch(e=>{console.error(e);process.exitCode=1});
