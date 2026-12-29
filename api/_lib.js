const crypto=require('crypto');
const PASS=process.env.ADMIN_PASSWORD||'',KEY=(process.env.ADMIN_TOTP_SECRET||'').toUpperCase().replace(/[\s=]/g,'');
const ready=()=>PASS.length>=10&&/^[A-Z2-7]{32,}$/.test(KEY);
const sign=v=>crypto.createHmac('sha256',PASS+KEY).update(v).digest('hex');
const same=(a,b)=>crypto.timingSafeEqual(crypto.createHash('sha256').update(a).digest(),crypto.createHash('sha256').update(b).digest());
function authed(req){const m=/(?:^|; )sid=(\d+)\.([a-f0-9]{64})/.exec(req.headers.cookie||'');return ready()&&!!m&&Number(m[1])>Date.now()&&same(m[2],sign(m[1]))}
const cookie=(v,age)=>`sid=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`;
const sameSite=req=>!req.headers.origin||new URL(req.headers.origin).host===req.headers.host;
function step(code){const bits=[...KEY].map(c=>'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0')).join('');
 const key=Buffer.from(bits.match(/.{8}/g).map(b=>parseInt(b,2))),now=Math.floor(Date.now()/3e4);
 for(const s of [now-1,now,now+1]){const m=Buffer.alloc(8);m.writeBigUInt64BE(BigInt(s));const h=crypto.createHmac('sha1',key).update(m).digest(),o=h[19]&15;
  if(String((h.readUInt32BE(o)&0x7fffffff)%1e6).padStart(6,'0')===code)return s}
 return 0}
module.exports={PASS,ready,sign,same,authed,cookie,sameSite,step};
