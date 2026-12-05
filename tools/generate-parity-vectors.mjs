#!/usr/bin/env node
// Offline: node tools/generate-parity-vectors.mjs /path/to/cap > tests/fixtures/parity-vectors.json
// Source pinned in src/Instrumentation/UPSTREAM.md. Runs the real upstream functions.
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=resolve(process.argv[2]);
const load=p=>import(pathToFileURL(resolve(root,p)).href);
const {detectAutomation}=await load('core/src/detect.js');
const {boundValues,serializeBound,verifyInstrumentationResult}=await load('core/src/instrumentation.js');
const test=readFileSync(resolve(root,'core/test/detect.test.js'),'utf8');
const defs=test.slice(test.indexOf('const frac'),test.indexOf('describe('));
const {chromeHuman,firefoxHuman,safariHuman,nav,ints}=await import('data:text/javascript;base64,'+Buffer.from(defs+'\nexport {chromeHuman,firefoxHuman,safariHuman,nav,ints};').toString('base64'));
const clean=x=>JSON.parse(JSON.stringify(x));
const detect=[];
const add=(name,s)=>{s=clean(s);const r=detectAutomation(s,{fontStackCount:17});detect.push({name,input:s,inputJson:JSON.stringify(s),result:{pass:r.pass,blockedBy:r.blockedBy,riskFlags:r.riskFlags}});};
for(const [name,make] of Object.entries({chrome:chromeHuman,firefox:firefoxHuman,safari:safariHuman})){
 add(name,make());
 for(const key of Object.keys(make())){
  const s=make();delete s[key];add(name+' missing '+key,s);
 }
}
const patches={
 webdriver:{webdriver:true}, stripped:{webdriver:undefined}, headless:{ua:'HeadlessChrome/151'}, quantized:{fontWidths:Array.from({length:17},(_,i)=>1200+i*3)}, blankWidths:{fontWidths:Array(17).fill(0)}, gecko:{oscpu:'Linux',deviceMemory:8},
 outer:{outerWH:[1000,1300]}, viewport:{innerWH:[1920,1080],outerWH:[1920,1200]}, blankBrands:{uaData:{brands:[],mobile:false}}, stealth:{stealth:{iframe:true,runtime:true}}, chromeMissing:{engine:{hasChrome:false}},
 worker:{workerNav:{platform:'Win32',hc:1}}, native:{tamper:{toDataURL:false},lies:['permissionsQuery']}, engine:{ua:'Mozilla/5.0 Safari/605.1',evalLen:33}, os:{ua:'Windows NT Chrome/151',activeText:['rgb(255, 0, 0)',false]},
 langs:{langs:[0,false]}, host:{host:{nav:{platform:'Win32',webdriver:true},doc:true,cdp:true,ha:['data-playwright']}}, cdp:{cdp:{trap:true,shadow:false}}, gpu:{gpu:{f:true,v:'NVIDIA'},mainNav:{gl:'Apple GPU'}},
 canvas:{cv:[0,100]}, arch:{hev:{ar:'arm'},na:255}, globals:{ig:['foo']}, devtools:{sd:['isTrusted','webdriver']}, order:{no:['webdriver']}, shader:{glsh:{r:'Apple GPU',t:'hlsl'}}, voices:{voices:[5,0]}, fonts:{fm:1200.88,fontWidths:Array(17).fill(1200.88)},
 linux:{ua:'Mozilla/5.0 Linux Chrome/151',screen:{dpr:1,width:1920,height:1080},fontWidths:Array.from({length:17},(_,i)=>1200+i*3)},
 mobile:{ua:'Mozilla/5.0 Android Chrome/151',uaData:{brands:['Chromium/151'],mobile:true},maxTouchPoints:5,mainNav:{platform:'Linux armv8l'},hev:{ar:'x86'},na:127}
};
for(const [name,p] of Object.entries(patches))add(name,{...chromeHuman(),...p});
// Scenarios ported from upstream detect.test.js (capjs-core 0.1.23): each is added as a vector so the PHP rules run the same inputs.
const WIN_UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36';
const LINUX_FF='Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0';
const hDet=()=>({...chromeHuman(),hev:{pv:'15.1.0',ar:'arm',fv:'151.0.7000.1',bi:'64',fl:'Google Chrome,Chromium,Not.A/Brand'},lies:[],stealth:{iframe:false,runtime:false},activeText:['rgb(255, 0, 0)',false],evalLen:33,langs:[2,true],host:{nav:{...nav(),webdriver:false},doc:false,cdp:false}});
for(const [real,shown] of [[20,16],[20,14],[20,12],[8,4],[7,6],[4,2],[4,8],[20,10],[8,2],[8,5]]){
 const S=chromeHuman();S.mainNav=nav({hc:shown});S.workerNav=nav({hc:real});add(`helium cores ${real} shown ${shown}`,S);
}
const vivo='Mozilla/5.0 (Linux; Android 16; V2307A Build/BP2A.250605.031.A3) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Mobile Safari/537.36';
for(const [name,ua,shown] of [['vivo 1',vivo,1],['vivo 2',vivo,2],['vivo 3',vivo,3],['samsung 1',vivo.replace('V2307A','SM-S918B'),1]]){
 const S=chromeHuman();S.ua=ua;S.mainNav=nav({ua,hc:shown});S.workerNav=nav({ua,hc:8});add(name,S);
}
for(const [name,hc] of [['ddg fixed cores 4',4],['ddg fixed cores 8',8],['ddg odd cores',16]]){
 const S=safariHuman();S.mainNav=nav({ua:S.ua,brands:null,hc,ddg:true});S.workerNav=nav({ua:S.ua,brands:null,hc:8});add(name,S);
}
{const S=safariHuman();S.mainNav=nav({ua:S.ua,brands:null,hc:6});S.workerNav=nav({ua:S.ua,brands:null,hc:8});add('lower cores outside chromium',S);}
for(const [name,ddg] of [['ddg extra brand',true],['extra brand without ddg marker',false]]){
 const S=chromeHuman();const brands='Chromium/157,Not.A/Brand/99,Microsoft Edge WebView2/157';
 S.mainNav=nav({brands:`${brands},DuckDuckGo/157`,...(ddg?{ddg:true}:{})});S.workerNav=nav({brands});add(name,S);
}
{const S=hDet();S.mainNav=nav({brands:'Chromium/157,Not.A/Brand/99,DuckDuckGo/157',ddg:true});S.host.nav={...S.host.nav,brands:'Chromium/157,Not.A/Brand/99',hc:4};S.mainNav.hc=8;S.workerNav=nav({brands:'Chromium/157,Not.A/Brand/99'});add('ddg frame mismatch exempt',S);}
{const S=hDet();S.host.nav={...S.host.nav,brands:'Chromium/157',hc:4};add('frame mismatch without ddg',S);}
const ffAndroid=(version=160,workerVersion=version)=>{
 const S=firefoxHuman();
 S.ua=`Mozilla/5.0 (X11; Linux x86_64; rv:${version}.0) Gecko/20100101 Firefox/${version}.0`;S.oscpu='Linux armv81';S.maxTouchPoints=5;
 S.screen={width:1280,height:800};S.innerWH=[1280,720];S.outerWH=[1280,720];
 S.mainNav=nav({ua:S.ua,platform:'Linux armv81',brands:null});
 S.workerNav=nav({ua:`Mozilla/5.0 (Android 15; Mobile; rv:${workerVersion}.0) Gecko/${workerVersion}.0 Firefox/${workerVersion}.0`,platform:'Linux armv81',brands:null});
 return S;
};
add('firefox android desktop mode',ffAndroid());
add('firefox android desktop mode other worker version',ffAndroid(160,159));
{const S=ffAndroid();S.engine={hasMozInnerScreenX:false,hasChrome:false};S.productSub='20030107';S.oscpu='__undefined';add('android firefox worker on non-gecko',S);}
{const S=chromeHuman();S.ua='Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36';S.screen={width:1366,height:768,dpr:1.25};S.fontWidths=ints(17);add('chromeos fractional scale whole text',S);}
{const S=chromeHuman();S.ua=WIN_UA;S.screen={width:1920,height:1080,dpr:1};S.fontWidths=ints(17);add('chrome windows whole-pixel text',S);}
{const S=chromeHuman();S.ua=WIN_UA;S.screen={width:1536,height:864,dpr:1.25};S.fontWidths=[1212,1145.6,980,1212,1145.6,1080,1218.4,1145.6,1145.6,1145.6,1374.4,1145.6,1207.2,1123.2,1145.6,1212,1145.6];add('chrome windows 125 percent text',S);}
{const S=firefoxHuman();S.ua='Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0';S.oscpu='Windows NT 10.0; Win64; x64';S.screen={width:1920,height:1080,dpr:1};S.fontWidths=[1195,1148,1000,1195,1148,1075,1211,1148,1148,1148,1148,1148,1197.27,1126,1148,1148,1148];add('firefox windows mostly whole',S);}
for(const [name,dpr] of [['firefox linux whole text dpr 1',1],['firefox linux whole text dpr 2',2],['firefox linux whole text dpr 1.5',1.5]]){
 const S=firefoxHuman();S.ua=LINUX_FF;S.oscpu='Linux x86_64';S.screen={width:1920,height:1080,dpr};S.fontWidths=ints(17);add(name,S);
}
{const S=chromeHuman();S.ua='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36';S.screen={width:1920,height:1080,dpr:2};S.fontWidths=ints(17);add('chrome linux whole text dpr 2',S);}
for(const [name,outerH] of [['windows maximized 882 vs 864',882],['window exactly slack over screen',884],['window beyond slack over screen',885]]){
 const S=chromeHuman();S.isExtended=false;S.screen={width:1536,height:864,dpr:1.25};S.outerWH=[1554,outerH];add(name,S);
}
for(const [name,brave] of [['brave fixed screen zoomed out',true],['non-brave fixed screen zoomed out',false]]){
 const S=chromeHuman();S.mainNav=nav({brave});S.workerNav=nav({brave});S.isExtended=false;S.screen={width:3840,height:2160,dpr:1};S.outerWH=[4268,2400];S.innerWH=[4260,2392];add(name,S);
}
{const S=chromeHuman();S.mainNav=nav({brave:true});S.workerNav=nav({brave:true});S.isExtended=false;S.screen={width:1900,height:1000,dpr:1};S.outerWH=[1900,1100];S.innerWH=[1900,1000];add('brave odd screen still blocks',S);}
{const S=chromeHuman();S.ua='Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/31.0 Chrome/148.0.0.0 Mobile Safari/537.36';S.uaData={...S.uaData,mobile:true,platform:'Android'};S.isExtended=false;S.screen={width:384,height:832,dpr:2.8125};S.outerWH=[384,870];add('samsung internet taller window',S);}
for(const touch of [5,0]){
 const S=chromeHuman();S.ua='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/31.0 Chrome/148.0.0.0 Safari/537.36';S.maxTouchPoints=touch;S.isExtended=false;S.screen={width:360,height:800,dpr:4.21875};S.outerWH=[384,832];add('samsung desktop mode phone touch '+touch,S);
}
{const S=hDet();S.uaData.brands=[];S.hev={pv:'',ar:'',fv:'',bi:'',fl:''};add('blank brands risk only',S);}
{const S=hDet();S.hev={pv:'',ar:'',fv:'',bi:'',fl:''};add('blank high entropy hints only',S);}
{const S=hDet();S.ua='Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Mobile Safari/537.36';S.uaData={mobile:true,brands:[]};add('empty brands on android',S);}
for(const tzo of [-540,0,7,15,7.5,1681]){const S=hDet();S.tzo=tzo;add('timezone '+tzo,S);}
{const S=hDet();S.ua=WIN_UA;for(const lc of [[1215752191,true],[2147483647,false]]){add('windows libc '+lc[0],{...S,lc});}}
for(const lc of [[2147483647,false],[1215752191,true],null]){const S=hDet();S.lc=lc;add('mac libc '+JSON.stringify(lc),S);}
for(const ws of [4,3,2]){const S=hDet();S.ws=ws;add('mac word step '+ws,S);}
for(const ws of [3,4]){const S=hDet();S.ua=WIN_UA;S.ws=ws;add('windows word step '+ws,S);}
{const S=hDet();S.ua='Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0';S.uaDataPresent=false;S.engine={...S.engine,hasChrome:false,hasMozInnerScreenX:true};S.ws=3;add('firefox word step',S);}
{const S=firefoxHuman();S.glsh={r:'ANGLE (Apple, ANGLE Metal Renderer: Apple M1), or similar',t:'glsl'};add('firefox sanitized metal renderer',S);}
{const S=hDet();S.glsh={r:'ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)',t:'glsl'};add('chrome metal renderer compiling glsl',S);}
// Review follow-ups: branches the first port left unexercised, plus inputs where PHP type juggling could diverge from JS.
for(const [name,brave] of [['viewport override skipped on brave fixed screen',true],['viewport override flagged without brave',false]]){
 const S=chromeHuman();S.mainNav=nav({brave});S.workerNav=nav({brave});S.screen={width:1920,height:1080};S.innerWH=[1920,1080];S.outerWH=[1920,1100];add(name,S);
}
for(const [name,screen,innerWH,outerWH] of [['viewport override screen without size',{},[0,0],[945,1060]],['viewport override string screen size',{width:'1920',height:'1080'},[1920,1080],[1920,1200]],['viewport override null screen size',{width:null,height:null},[0,0],[945,1060]]]){
 const S=chromeHuman();S.screen=screen;S.innerWH=innerWH;S.outerWH=outerWH;add(name,S);
}
for(const [name,shown,real] of [['ddg cores 8 worker 12',8,12],['ddg cores 8 worker 16',8,16],['ddg cores 4 worker 12',4,12]]){
 const S=safariHuman();S.mainNav=nav({ua:S.ua,brands:null,hc:shown,ddg:true});S.workerNav=nav({ua:S.ua,brands:null,hc:real});add(name,S);
}
{const S=safariHuman();S.mainNav=nav({ua:S.ua,brands:null,hc:8});S.workerNav=nav({ua:S.ua,brands:null,hc:12});add('cores 8 worker 12 without ddg',S);}
{const S=hDet();const brands='Chromium/157,Not.A/Brand/99';S.mainNav=nav({brands:`${brands},DuckDuckGo/157`,hc:8});S.workerNav=nav({brands:`${brands},DuckDuckGo/157`,hc:8});S.host.nav={...S.host.nav,brands,hc:4,ddg:true};add('frame mismatch exempt by host ddg only',S);}
{const S=firefoxHuman();S.ua='Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0';S.oscpu='Windows NT 10.0; Win64; x64';S.screen={width:1920,height:1080,dpr:1};S.fontWidths=ints(17);add('firefox windows whole text',S);}
for(const [shown,real] of [[2,1e20],[16,1e20],[2,1e19],[16,1e19]]){
 const S=chromeHuman();S.mainNav=nav({hc:shown});S.workerNav=nav({hc:real});add(`huge worker cores ${real} shown ${shown}`,S);
}
for(const t of ['hlsl','metal']){const S=chromeHuman();S.glsh={r:'Apple GPU\n',t};add('apple gpu renderer with trailing newline '+t,S);}
{const S=chromeHuman();S.mainNav=nav({platform:'MacIntel'});S.workerNav=nav({platform:123});S.maxTouchPoints=5;add('numeric worker platform',S);}
{const S=chromeHuman();S.mainNav=nav({platform:true});S.workerNav=nav({platform:false});S.hev={ar:'x86'};S.na=127;add('boolean platforms with arch hint',S);}
{const S=chromeHuman();S.mainNav=nav({platform:123});S.hev={ar:'x86'};S.na=127;add('numeric main platform with arch hint',S);}
for(const key of ['uaData','plugins','engine','screen','mainNav','tamper','outerWH','fontWidths','host','workerNav','hev','stealth','lies','ig','sd','no','cv','gpu','voices'])for(const value of [null,17,'bad',[],{}])add('malformed '+key+' '+JSON.stringify(value),{...chromeHuman(),[key]:value});
const now=1_000_000;
const meta={id:'0123456789abcdef0123456789abcdef',iat:now-1000,expires:now+60000,vars:['aaaa','bbbb','cccc','dddd'],binding:{pv:[-1234567,89012345,-123,777],sl:[123456,234567,345678,456789],hs:[89123456,987654321],j:[0,2]},blockAutomatedBrowsers:false,detectAutomatedInteractions:false,blockAutomatedInteractions:false,behavior:false,behaviorEnforced:false};
const base={v:1,el:100,p:chromeHuman(),vp:[945,868],hp:{nav:{brands:'Google Chrome/151'},cdp:false},ag:[],ce:0,ia:null,bh:null};
const payload=(m,d)=>{const serialized=serializeBound(clean(d));return {i:m.id,state:Object.fromEntries(m.vars.map((v,i)=>[v,boundValues(m.binding,serialized)[i]])),d:serialized};};
const verify=[];
const check=(name,m,p)=>{const r=verifyInstrumentationResult(m,p,now); const out={valid:r.valid};for(const k of ['reason','riskFlags','blockedBy','trace','agent'])if(r[k]!==undefined)out[k]=r[k];verify.push({name,meta:m,payload:p,now,result:out});};
check('valid',meta,payload(meta,base));
for(const [name,p] of Object.entries(patches)){
 const m={...meta,blockAutomatedBrowsers:true};const d={...base,p:{...chromeHuman(),...p}};check('gated '+name,m,payload(m,d));
}
for(const [name,over,policy] of [
 ['unreachable',{hp:null},{blockAutomatedBrowsers:true}],['legacy',{lw:1},{blockAutomatedInteractions:true}],['isolated',{is:1},{blockAutomatedBrowsers:true}],['legacy report',{lw:1},{}],['isolated report',{is:1},{}],['eval',{ce:2},{}],['null eval',{ce:null},{}],
 ['clicks',{ia:[3,0]},{detectAutomatedInteractions:true}],['keys block',{ia:[0,3]},{detectAutomatedInteractions:true,blockAutomatedInteractions:true}],['missing ia',{}, {detectAutomatedInteractions:true}],
 ['stale',{el:70000},{}],['future',{el:10000},{}],['unknown data',{unknown:1},{}],['bad version',{v:2},{}],['bad codes',{ag:['z','a']},{}],['many codes',{ag:Array.from({length:33},(_,i)=>'a'+String.fromCharCode(97+(i/26|0),97+i%26))},{}],['automation code',{ag:['automation']},{}],
 ['behavior missing',{}, {behavior:true}],['reduced behavior report',{lw:1},{behavior:true,behaviorEnforced:false}],['reduced behavior block',{lw:1},{behavior:true,behaviorEnforced:true}],['probe missing',{p:null},{blockAutomatedBrowsers:true}]
]){const m={...meta,...policy};check(name,m,payload(m,{...base,...over}));}
for(const [name,over] of Object.entries({badHost:{hp:{nav:{brands:{toString:1}}}},badMain:{p:{...chromeHuman(),mainNav:{brands:{toString:1}}}},badWebdriver:{p:{...chromeHuman(),webdriver:{toString:1}}},badUa:{p:{...chromeHuman(),ua:{toString:1}}},badBrands:{p:{...chromeHuman(),uaData:{brands:[{toString:1}]}}},badLangs:{p:{...chromeHuman(),langs:[{toString:1},true]}},badPrototype:{hp:{constructor:{evil:1}}},nullTamper:{p:{...chromeHuman(),tamper:null}}}))check(name,meta,payload(meta,{...base,...over}));
for(const count of [20000,33000])check('unicode boundary '+count,meta,payload(meta,{...base,hp:{tag:'😀'.repeat(count)}}));
for(const [name,patch] of Object.entries({id:{i:'wrong'},extra:{evil:true},state:{state:{aaaa:1}},nonstr:{d:1},oversized:{d:' '.repeat(65537)},tampered:{d:payload(meta,{...base,ce:1}).d}}))check(name,meta,{...payload(meta,base),...patch});
const encoding=['plain','é中😀','\u2028\u2029',JSON.stringify({n:1e-7,b:1e21})].map(value=>({value,seed:12345678,hash:boundValues({...meta.binding,pv:[0,0,0,0],sl:[0,0,0,0]},value)}));
const {analyzeBehavior,validateTrace}=await load('core/src/behavior.js');
const {AGENT_ARTIFACTS,agentFromCodes,agentFromTrace,agentFromHeaders,summarizeAgent}=await load('core/src/agents.js');
const bsrc=readFileSync(resolve(root,'core/test/behavior.test.js'),'utf8');
const bdefs=bsrc.slice(bsrc.indexOf('const ENV'),bsrc.indexOf('describe('));
const {base:traceBase,humanMoves,pointerAct}=await import('data:text/javascript;base64,'+Buffer.from(bdefs+'\nexport {base,humanMoves,pointerAct};').toString('base64'));
const behavior=[];
const badd=(name,t,ctx={})=>{t=clean(t);behavior.push({name,input:t,ctx,invalid:validateTrace(t),result:analyzeBehavior(t,ctx)});};
badd('missing',null);badd('empty',{});badd('no interaction',traceBase());
const human=traceBase({m:humanMoves(512.4,331.7,4000),a:pointerAct()});
badd('human',human);badd('replay',human,{replayed:true});
badd('ios tap zero screen offset',{...human,a:{...human.a,sox:0,soy:0,pt:2}});
badd('mouse zero screen offset',{...human,a:{...human.a,sox:0,soy:0,pt:0}});
badd('pen zero screen offset',{...human,a:{...human.a,sox:0,soy:0,pt:1}});
for(const [name,patch] of Object.entries({untrusted:{tr:0},hidden:{hid:1},center:{cx:0,cy:0},leak:{sox:0,soy:0},instant:{u:4001},unseen:{t:50,u:55},key:{k:1,u:4001},click:{k:2},touch:{pt:2,cw:1,ch:1,pr:0.5}}))badd(name,{...human,a:{...human.a,...patch}});
for(const [name,patch] of Object.entries({warp:{m:[]},idle:{m:[],last:1},scroll:{us:3990},neverVisible:{vis:-1},slowClock:{res:20},n:{n:[1,2,0,0,0,0,0,1,3,4,2]}}))badd(name,{...human,...patch});
for(const step of [10,50,100,137])for(const dwell of [0,25,50])badd('typing '+step+' '+dwell,traceBase({k:Array.from({length:12},(_,i)=>[i*step,dwell])}));
for(const d of [0,0.003]){
 const m=Array.from({length:20},(_,i)=>[3500+i*20,100+i*12+(d?d*i*i*i:0),200+i*5+(d?d*i*i*i:0),1,0]);
 badd('path '+d,traceBase({m,a:pointerAct({x:m.at(-1)[1],y:m.at(-1)[2]})}));
}
for(const key of Object.keys(traceBase())){const t=traceBase();delete t[key];badd('missing '+key,t);}
for(const [name,patch] of Object.entries({res:{res:-1},env:{env:[0]},counters:{n:[-1,0,0,0,0,0,0,0,0,0]},moves:{m:Array(321).fill([1,2,3,1,0])},move:{m:[[1,2,3,1]]},order:{m:[[2000,1,1,1,0],[0,1,1,1,0]]},keys:{k:Array(65).fill([1,1])},key:{k:[[1,70000]]},activation:{a:{k:3}}}))badd('malformed '+name,{...traceBase(),...patch});
badd('strict',traceBase({m:[],a:pointerAct({cx:0,cy:0,u:4001}),last:1}),{strict:true,threshold:0.4});
const agents=[];
for(const code of Object.keys(AGENT_ARTIFACTS).concat(['unknown','automation'])){
 const input=[code];const found=agentFromCodes(input);agents.push({name:'code '+code,kind:'codes',input,found,result:summarizeAgent(found)});
}
for(const v of behavior.filter(v=>v.input&&v.invalid===null)){
 const found=agentFromTrace(v.input);agents.push({name:'trace '+v.name,kind:'trace',input:v.input,found,result:summarizeAgent(found)});
}
for(const ua of ['Claude-Agent/1','Google-Agent','Manus-User/1','ChatGPT-User/1','GrokAgent','Agent-NovaAct/1','TwinAgent/1','CloudflareBrowserRenderingCrawler/1','Claude-User','claude-code/1','Perplexity-User/1','MistralAI-User/1','meta-externalfetcher/1','HarkBot/1','Mozilla/5.0 (Macintosh) Claude/1.2.3 Chrome/130','Mozilla/5.0 Windows NT Chrome/151']){
 const input={'User-Agent':ua,'Sec-CH-UA-Platform':'"Linux"'};const found=agentFromHeaders(input);agents.push({name:'header '+ua,kind:'headers',input,found,result:summarizeAgent(found)});
}
for(const host of ['chatgpt.com','agent.bot.goog','api.manus.im','cursorusercontent.com','www.kernel.sh','foo.example.com','abc.keydirectory.signer.xyz.on.aws']){
 const input={'Signature-Agent':'sig="https://'+host+'"'};const found=agentFromHeaders(input);agents.push({name:'signature '+host,kind:'headers',input,found,result:summarizeAgent(found)});
}
const all={detect,verify,encoding,behavior,agents};
console.log('{\n'+Object.entries(all).map(([k,v])=>JSON.stringify(k)+': [\n'+v.map(x=>JSON.stringify(x)).join(',\n')+'\n]').join(',\n')+'\n}');
