const {put,list,del}=require('@vercel/blob');
const crypto=require('crypto'),L=require('./_lib');
const kinds={jpg:b=>b[0]===255&&b[1]===216,png:b=>b.toString('hex',0,4)==='89504e47',webp:b=>b.toString('ascii',8,12)==='WEBP'};
module.exports=async(req,res)=>{try{
 if(req.method==='GET'){
  const {blobs}=await list({prefix:'projects/',limit:1000});
  const all=await Promise.all(blobs.map(b=>fetch(b.url).then(r=>r.json())));
  return res.json(all.sort((a,b)=>a.at-b.at));
 }
 if(!L.sameSite(req)||!L.authed(req))return res.status(401).json({error:'Please sign in'});
 if(req.method==='DELETE'){
  const id=String(req.query.id||'');if(!/^[a-f0-9]{16}$/.test(id))return res.status(400).json({error:'Bad id'});
  for(const prefix of ['projects/'+id,'images/'+id]){const {blobs}=await list({prefix});if(blobs.length)await del(blobs.map(b=>b.url))}
  return res.json({ok:true});
 }
 if(req.method!=='POST')return res.status(405).json({error:'Not allowed'});
 const d=req.body||{},img=/^data:image\/(jpeg|png|webp);base64,(.+)$/.exec(d.image||'');
 if(!d.title||!img)return res.status(400).json({error:'Title and a JPG, PNG or WebP image are required'});
 const ext=img[1]==='jpeg'?'jpg':img[1],buf=Buffer.from(img[2],'base64');
 if(!kinds[ext](buf))return res.status(400).json({error:'That file is not a valid image'});
 if(d.link&&!/^https?:\/\//i.test(d.link))return res.status(400).json({error:'Link must start with https://'});
 const id=crypto.randomBytes(8).toString('hex');
 const {url}=await put(`images/${id}.${ext}`,buf,{access:'public',contentType:'image/'+img[1]});
 await put(`projects/${id}.json`,JSON.stringify({id,at:Date.now(),type:d.type==='erp'?'erp':'website',title:String(d.title).slice(0,100),description:String(d.description||'').slice(0,600),link:String(d.link||''),image:url}),{access:'public',contentType:'application/json'});
 res.json({ok:true});
}catch(e){console.error(e);res.status(500).json({error:'Server error. Check that a public Blob store is connected.'})}};
