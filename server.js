const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PASS=process.env.ADMIN_PASSWORD||'';
if(PASS.length<10){console.error('Set ADMIN_PASSWORD (10+ characters).');process.exit(1)}
const KEY=(process.env.ADMIN_TOTP_SECRET||'').toUpperCase().replace(/[\s=]/g,'');
if(!/^[A-Z2-7]{32,}$/.test(KEY)){console.error('Set ADMIN_TOTP_SECRET. Create one with: node setup.js');process.exit(1)}
const key=Buffer.from([...KEY].map(c=>'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0')).join('').match(/.{8}/g).map(b=>parseInt(b,2)));
let used=0;
function totp(code){const now=Math.floor(Date.now()/3e4);for(const step of [now-1,now,now+1]){if(step<=used)continue;const m=Buffer.alloc(8);m.writeBigUInt64BE(BigInt(step));const h=crypto.createHmac('sha1',key).update(m).digest(),o=h[19]&15;if(String((h.readUInt32BE(o)&0x7fffffff)%1e6).padStart(6,'0')===code){used=step;return true}}return false}
const at=(...p)=>path.join(__dirname,...p),DB=at('data','projects.json'),UP=at('data','uploads');
fs.mkdirSync(UP,{recursive:true});
const load=()=>fs.existsSync(DB)?JSON.parse(fs.readFileSync(DB)):[];
const save=l=>{fs.writeFileSync(DB+'.tmp',JSON.stringify(l,null,2));fs.renameSync(DB+'.tmp',DB)};
const sessions=new Map(),fails={n:0,t:0},hash=v=>crypto.createHash('sha256').update(v).digest();
const hashes=[];for(const f of ['index.html','admin/panel.html'])for(const m of fs.readFileSync(path.join(__dirname,f),'utf8').matchAll(/<script>([\s\S]*?)<\/script>/g))hashes.push("'sha256-"+crypto.createHash('sha256').update(m[1].replace(/\r\n?/g,'\n')).digest('base64')+"'");
const CSP=`default-src 'self'; script-src ${hashes.join(' ')}; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`;
const send=(res,code,body,type='application/json',extra={})=>{res.setHeader('Content-Security-Policy',CSP);res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');res.setHeader('Strict-Transport-Security','max-age=31536000');res.writeHead(code,{'Content-Type':type,'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY',...extra});res.end(type==='application/json'?JSON.stringify(body):body)};
const body=req=>new Promise((ok,no)=>{let a=[],n=0;req.on('data',c=>{n+=c.length;if(n>6e6){no(new Error('Image too large'));req.destroy()}else a.push(c)});req.on('end',()=>{try{ok(JSON.parse(Buffer.concat(a)))}catch(e){no(new Error('Bad request'))}})});
const token=req=>(/(?:^|; )sid=([a-f0-9]+)/.exec(req.headers.cookie||'')||[])[1];
const authed=req=>(sessions.get(token(req))||0)>Date.now();
const kinds={jpg:b=>b[0]===255&&b[1]===216,png:b=>b.toString('hex',0,4)==='89504e47',webp:b=>b.toString('ascii',8,12)==='WEBP'};

http.createServer(async(req,res)=>{try{
 const u=req.url.split('?')[0],m=req.method;
 if(req.headers['x-forwarded-proto']==='http')return send(res,308,'','text/plain',{Location:'https://'+req.headers.host+req.url});
 if(m!=='GET'&&req.headers.origin&&new URL(req.headers.origin).host!==req.headers.host)return send(res,403,{error:'Blocked'});
 if(m==='GET'&&u==='/')return send(res,200,fs.readFileSync(at('index.html')),'text/html; charset=utf-8');
 if(m==='GET'&&/^\/(backend|manage)\/?$/.test(u))return send(res,302,'','text/plain',{Location:'/admin'});
 if(m==='GET'&&/^\/admin\/?$/.test(u))return send(res,200,fs.readFileSync(at('admin','panel.html')),'text/html; charset=utf-8',{'X-Robots-Tag':'noindex','Cache-Control':'no-store'});
 if(m==='GET'&&u==='/api/projects')return send(res,200,load());
 const f=/^\/uploads\/([a-f0-9]+\.(jpg|png|webp))$/.exec(u);
 if(m==='GET'&&f&&fs.existsSync(path.join(UP,f[1])))return send(res,200,fs.readFileSync(path.join(UP,f[1])),'image/'+(f[2]==='jpg'?'jpeg':f[2]));
 if(m==='POST'&&u==='/api/login'){
  if(Date.now()-fails.t>9e5)fails.n=0;
  if(fails.n>=8)return send(res,429,{error:'Too many tries. Wait 15 minutes.'});
  const d=await body(req);
  if(!crypto.timingSafeEqual(hash(String(d.password)),hash(PASS))||!totp(String(d.code))){fails.n++;fails.t=Date.now();return send(res,401,{error:'Wrong password or code'})}
  const t=crypto.randomBytes(32).toString('hex');sessions.set(t,Date.now()+288e5);
  const secure=req.headers['x-forwarded-proto']==='https'?'; Secure':'';
  return send(res,200,{ok:true},'application/json',{'Set-Cookie':`sid=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${secure}`});
 }
 if(!u.startsWith('/api/'))return send(res,404,{error:'Not found'});
 if(!authed(req))return send(res,401,{error:'Please sign in'});
 if(m==='POST'&&u==='/api/logout'){sessions.delete(token(req));return send(res,200,{ok:true},'application/json',{'Set-Cookie':'sid=; Path=/; Max-Age=0'})}
 if(m==='POST'&&u==='/api/projects'){
  const d=await body(req),img=/^data:image\/(jpeg|png|webp);base64,(.+)$/.exec(d.image||'');
  if(!d.title||!img)throw new Error('Title and a JPG, PNG or WebP image are required');
  const ext=img[1]==='jpeg'?'jpg':img[1],buf=Buffer.from(img[2],'base64');
  if(!kinds[ext](buf))throw new Error('That file is not a valid image');
  if(d.link&&!/^https?:\/\//i.test(d.link))throw new Error('Link must start with https://');
  const id=crypto.randomBytes(8).toString('hex');fs.writeFileSync(path.join(UP,id+'.'+ext),buf);
  const list=load();list.push({id,type:d.type==='erp'?'erp':'website',title:String(d.title).slice(0,100),description:String(d.description||'').slice(0,600),link:String(d.link||''),image:`/uploads/${id}.${ext}`});
  save(list);return send(res,200,{ok:true});
 }
 const del=/^\/api\/projects\/([a-f0-9]+)$/.exec(u);
 if(m==='DELETE'&&del){const list=load(),x=list.find(p=>p.id===del[1]);if(x){fs.rmSync(path.join(UP,path.basename(x.image)),{force:true});save(list.filter(p=>p!==x))}return send(res,200,{ok:true})}
 send(res,404,{error:'Not found'});
}catch(e){if(!res.headersSent)send(res,400,{error:e.message})}}).listen(process.env.PORT||3000,()=>console.log('Running on port '+(process.env.PORT||3000)));
