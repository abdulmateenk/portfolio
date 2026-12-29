const crypto=require('crypto');
const PASS=process.env.ADMIN_PASSWORD||'';
const ready=()=>PASS.length>=10;
const sign=v=>crypto.createHmac('sha256',PASS).update(v).digest('hex');
const same=(a,b)=>crypto.timingSafeEqual(crypto.createHash('sha256').update(a).digest(),crypto.createHash('sha256').update(b).digest());
function authed(req){const m=/(?:^|; )sid=(\d+)\.([a-f0-9]{64})/.exec(req.headers.cookie||'');return ready()&&!!m&&Number(m[1])>Date.now()&&same(m[2],sign(m[1]))}
const cookie=(v,age)=>`sid=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`;
const sameSite=req=>!req.headers.origin||new URL(req.headers.origin).host===req.headers.host;
module.exports={PASS,ready,sign,same,authed,cookie,sameSite};
