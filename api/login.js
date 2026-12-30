const L=require('./_lib');
module.exports=async(req,res)=>{try{
 if(!L.sameSite(req))return res.status(403).json({error:'Blocked'});
 if(req.method==='DELETE'){res.setHeader('Set-Cookie',L.cookie('',0));return res.json({ok:true})}
 if(req.method!=='POST')return res.status(405).json({error:'Not allowed'});
 if(!L.ready())return res.status(500).json({error:'Set ADMIN_PASSWORD (10+ characters) in Vercel, then redeploy'});
 const fails=await L.list('fails');
 if(fails.filter(b=>Date.now()-new Date(b.created_at)<9e5).length>=8)return res.status(429).json({error:'Too many tries. Wait 15 minutes.'});
 if(!L.same(String((req.body||{}).password),L.PASS)){await L.put('fails/'+Date.now()+'-'+Math.random().toString(36).slice(2),'1','text/plain');return res.status(401).json({error:'Wrong password'})}
 const exp=String(Date.now()+288e5);
 res.setHeader('Set-Cookie',L.cookie(exp+'.'+L.sign(exp),28800));res.json({ok:true});
}catch(e){console.error(e);res.status(500).json({error:'Server error. Check that Supabase is connected.'})}};
