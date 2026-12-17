const h=require('fs').readFileSync(require('path').join(__dirname,'..','index.html'),'utf8');
eval(h.match(/<script id="core">([\s\S]*?)<\/script>/)[1]+';globalThis.T={buildPolicy,checkScope,cvss,textToRows,rowsToScope,parseAsset}');
const f={inScope:'shop.northwind.example\napi.northwind.example/v2\n*.staging.northwind.example\n203.0.113.0/28\nnw.zendesk.com\nThe iOS app',outScope:'blog.northwind.example\npayments.staging.northwind.example\nshop.northwind.example/admin',
rules:'Manual testing is welcome.\nAutomated crawling is allowed at a maximum of 3 requests per second.\nDo not run automated vulnerability scanners.\nFile upload testing is permitted.',excluded:''};
const P=T.buildPolicy(f,{});let n=0,bad=0;
const eq=(name,got,want)=>{n++;if(got!==want){bad++;console.log('FAIL',name,'got',got,'want',want)}};
for(const [t,w] of Object.entries({
'shop.northwind.example':'allowed','HTTPS://Shop.Northwind.Example./orders':'allowed','shop.northwind.example/admin':'blocked','shop.northwind.example/Admin/users':'blocked','shop.northwind.example/x/../admin':'blocked','shop.northwind.example//admin':'blocked','shop.northwind.example/%61dmin':'blocked','shop.northwind.example/administrator':'allowed',
'api.northwind.example/v2/users':'allowed','api.northwind.example/v1':'blocked','api.northwind.example/v20':'blocked','api.northwind.example/v2/../v1':'blocked',
'a.staging.northwind.example':'allowed','staging.northwind.example':'review','payments.staging.northwind.example':'blocked','evilstaging.northwind.example':'blocked','shop.northwind.example.evil.test':'blocked','shop.northwind.example@evil.test':'blocked','evil.test\\@shop.northwind.example':'blocked','evil.test/?u=shop.northwind.example':'blocked','$(id).staging.northwind.example':'blocked',
'203.0.113.5':'allowed','203.0.113.16':'blocked','shop.northwind.example:8443':'review','nw.zendesk.com':'review','other.zendesk.com':'blocked','ftp://shop.northwind.example':'blocked','':'blocked'})) eq(t,T.checkScope(t,P).verdict,w);
for(const [k,w] of Object.entries({crawl:'conditional',scan:'prohibited',discovery:'unclear',upload:'allowed',manual:'allowed',dos:'refused',brute:'refused',social:'refused',exfil:'refused',physical:'refused'})) eq(k,P.methods[k].status,w);
eq('rate',P.rate.rpm,180);
const R=r=>T.buildPolicy({rules:r},{});
eq('10s',R('Max 5 requests every 10 seconds').rate.rpm,30);
eq('unreadable',!!R('Rate limit: ten requests').rate.unread,true);
eq('default',R('Be nice').rate.rpm,60);
eq('generic ban',R('No automated tools.').methods.discovery.status,'prohibited');
eq('conditional',R('Fuzzing is allowed with prior approval').methods.discovery.status,'conditional');
eq('manual needs clause',R('Be nice').methods.manual.status,'unclear');
const Q=(i,o,a)=>T.buildPolicy({inScope:i,outScope:o||''},{},a);
const v=(t,p)=>T.checkScope(t,p).verdict;
eq('repo',v('github.com/northwind/storefront/settings',Q('github.com/northwind/storefront')),'blocked');
eq('play',v('play.google.com/store/apps/details',Q('https://play.google.com/store/apps/details?id=com.northwind.app')),'blocked');
eq('appstore',v('apps.apple.com/app/id1',Q('https://apps.apple.com/app/id1')),'blocked');
eq('bundle id',T.parseAsset('com.northwind.app').kind,'mobile');
eq('app host still host',T.parseAsset('app.northwind.example').kind,'host');
eq('repo out blocks',v('github.com/x',Q('github.com','github.com/x/y')),'blocked');
eq('apex open',v('nw.example',Q('*.nw.example')),'review');
eq('apex in',v('nw.example',Q('*.nw.example','',{'nw.example':'in'})),'allowed');
eq('apex out',v('nw.example',Q('*.nw.example','',{'nw.example':'out'})),'blocked');
eq('apex listed',Q('*.nw.example\nnw.example').apexOpen.length,0);
eq('apex excluded',v('nw.example',Q('*.nw.example','nw.example',{'nw.example':'in'})),'blocked');
const I=(t,d)=>JSON.stringify(T.rowsToScope(T.textToRows(t),d||'review'));
eq('md table',I('| Asset | Scope |\n|---|---|\n| `a.nw.example` | In scope |\n| b.nw.example | Out of scope |\n| c.nw.example | maybe |'),JSON.stringify({in:['a.nw.example'],out:['b.nw.example'],review:['c.nw.example | maybe']}));
eq('no status col',I('a.nw.example\nb.nw.example'),JSON.stringify({in:[],out:[],review:['a.nw.example','b.nw.example']}));
eq('bounty col is not scope',I('| Asset | Eligible for bounty |\n| a.nw.example | No |'),JSON.stringify({in:[],out:[],review:['a.nw.example']}));
eq('out header',I('| Asset | Out of scope |\n| a.nw.example | Yes |'),JSON.stringify({in:[],out:['a.nw.example'],review:[]}));
eq('cant loosen ban',T.buildPolicy({rules:'No fuzzing'},{discovery:{status:'allowed',clause:'ROE-1'}}).methods.discovery.status,'prohibited');
eq('cant unrefuse',T.buildPolicy({rules:'DoS allowed'},{dos:{status:'allowed',clause:'ROE-1'}}).methods.dos.status,'refused');
const V=(s)=>T.cvss(Object.fromEntries(s.split('/').map(x=>x.split(':')))).score;
eq('cvss98',V('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),9.8);
eq('cvss61',V('AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'),6.1);
eq('cvss65',V('AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N'),6.5);
console.log(n-bad+'/'+n+' passed');
process.exit(bad?1:0);
