const crypto=require('crypto');
const PASS=process.env.ADMIN_PASSWORD||'';
const ready=()=>PASS.length>=10;
const sign=v=>crypto.createHmac('sha256',PASS).update(v).digest('hex');
const same=(a,b)=>crypto.timingSafeEqual(crypto.createHash('sha256').update(a).digest(),crypto.createHash('sha256').update(b).digest());
function authed(req){const m=/(?:^|; )sid=(\d+)\.([a-f0-9]{64})/.exec(req.headers.cookie||'');return ready()&&!!m&&Number(m[1])>Date.now()&&same(m[2],sign(m[1]))}
const cookie=(v,age)=>`sid=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`;
const sameSite=req=>!req.headers.origin||new URL(req.headers.origin).host===req.headers.host;
// Supabase Storage (public bucket "portfolio")
const URL_=(process.env.SUPABASE_URL||process.env.NEXT_PUBLIC_SUPABASE_URL||'').replace(/\/$/,'');
const SKEY=process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'';
const BUCKET='portfolio';
async function sb(path,method,body,type='application/json'){
 if(!URL_||!SKEY)throw new Error('Supabase variables are missing');
 const headers={apikey:SKEY,'Content-Type':type};
 if(SKEY.startsWith('eyJ'))headers.Authorization='Bearer '+SKEY;
 const r=await fetch(URL_+'/storage/v1/'+path,{method,headers,body});
 if(!r.ok)throw new Error('Supabase '+r.status+' '+await r.text());
 return r.json();
}
let made=false;
async function bucket(){if(made)return;try{await sb('bucket','POST',JSON.stringify({id:BUCKET,name:BUCKET,public:true}))}catch(e){if(!/exist|duplicate/i.test(e.message))throw e}made=true}
const publicUrl=p=>`${URL_}/storage/v1/object/public/${BUCKET}/${p}`;
async function put(p,body,type){await bucket();await sb(`object/${BUCKET}/${p}`,'POST',body,type)}
async function list(folder){await bucket();return sb('object/list/'+BUCKET,'POST',JSON.stringify({prefix:folder,limit:1000,sortBy:{column:'name',order:'desc'}}))}
const del=paths=>sb('object/'+BUCKET,'DELETE',JSON.stringify({prefixes:paths}));
module.exports={PASS,ready,sign,same,authed,cookie,sameSite,put,list,del,publicUrl};
