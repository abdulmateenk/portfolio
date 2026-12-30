const crypto=require('crypto'),L=require('./_lib');
const kinds={jpeg:b=>b[0]===255&&b[1]===216,png:b=>b.toString('hex',0,4)==='89504e47',webp:b=>b.toString('ascii',8,12)==='WEBP'};
const all=async()=>(await L.list('content')).map(f=>f.name).filter(n=>n.endsWith('.json')).sort().reverse();
module.exports=async(req,res)=>{try{
 if(req.method==='GET'){const [last]=await all();return res.json(last?await(await fetch(L.publicUrl('content/'+last))).json():{})}
 if(!L.sameSite(req)||!L.authed(req))return res.status(401).json({error:'Please sign in'});
 if(req.method==='POST'){ // one image
  const m=/^data:image\/(jpeg|png|webp);base64,(.+)$/.exec((req.body||{}).image||'');
  const buf=m&&Buffer.from(m[2],'base64');
  if(!m||!kinds[m[1]](buf))return res.status(400).json({error:'Use a JPG, PNG or WebP image'});
  const p=`media/${crypto.randomBytes(8).toString('hex')}.${m[1]}`;await L.put(p,buf,'image/'+m[1]);
  return res.json({url:L.publicUrl(p)});
 }
 if(req.method==='PUT'){
  const s=JSON.stringify(req.body||{});
  if(!s.startsWith('{')||s.length>2e6)return res.status(400).json({error:'Content is too large'});
  await L.put(`content/${Date.now()}.json`,s,'application/json');
  const old=(await all()).slice(10);if(old.length)await L.del(old.map(n=>'content/'+n)); // keep 10 backups
  return res.json({ok:true});
 }
 res.status(405).json({error:'Not allowed'});
}catch(e){console.error(e);res.status(500).json({error:'Server error. Check the Vercel logs.'})}};
