const {put,list}=require('@vercel/blob');
const L=require('./_lib');
module.exports=async(req,res)=>{try{
 if(!L.sameSite(req))return res.status(403).json({error:'Blocked'});
 if(req.method==='DELETE'){res.setHeader('Set-Cookie',L.cookie('',0));return res.json({ok:true})}
 if(req.method!=='POST')return res.status(405).json({error:'Not allowed'});
 if(!L.ready())return res.status(500).json({error:'Set ADMIN_PASSWORD and ADMIN_TOTP_SECRET in Vercel, then redeploy'});
 const {blobs}=await list({prefix:'fails/',limit:1000});
 if(blobs.filter(b=>Date.now()-new Date(b.uploadedAt)<9e5).length>=8)return res.status(429).json({error:'Too many tries. Wait 15 minutes.'});
 const d=req.body||{},s=L.step(String(d.code));
 let ok=L.same(String(d.password),L.PASS)&&s>0;
 // each code works only once: writing the same name twice fails
 if(ok)ok=await put('used/'+s,'1',{access:'public'}).then(()=>true,()=>false);
 if(!ok){await put('fails/'+Date.now(),'1',{access:'public',addRandomSuffix:true});return res.status(401).json({error:'Wrong password or code'})}
 const exp=String(Date.now()+288e5);
 res.setHeader('Set-Cookie',L.cookie(exp+'.'+L.sign(exp),28800));res.json({ok:true});
}catch(e){console.error(e);res.status(500).json({error:'Server error. Check that a public Blob store is connected.'})}};
