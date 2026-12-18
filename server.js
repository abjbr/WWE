const express=require('express'),{Pool}=require('pg'),crypto=require('crypto');
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.PGSSL==='1'?{rejectUnauthorized:false}:false});
const q=(s,p)=>pool.query(s,p).then(r=>r.rows);
const hs=c=>crypto.createHash('sha256').update((process.env.CODE_SALT||'')+String(c).trim()).digest('hex');
const PERMS=['wrestlers','shows','matches','results','titles'];
const app=express();app.set('trust proxy',1);app.use(express.json());app.get('/',(q,r)=>r.sendFile(__dirname+'/index.html'));
const wrap=f=>(a,b,c)=>f(a,b,c).catch(e=>b.status(e.status||(e.code==='23505'?409:400)).json({error:e.code==='23505'?'مكرر: الاسم أو الكود أو اللاعب مستخدم مسبقاً':e.message}));
const auth=wrap(async(req,res,next)=>{const t=(req.headers.authorization||'').slice(7);
 const[c]=await q("select c.* from sessions s join codes c on c.id=s.code_id where s.token=$1 and s.created>now()-interval '30 days'",[t]);
 if(!c)throw{status:401,message:'سجّل الدخول'};req.u=c;next()});
const need=p=>(req,res,next)=>req.u.is_boss||req.u.perms.includes(p)?next():res.status(403).json({error:'ليست لديك صلاحية'});
const boss=(req,res,next)=>req.u.is_boss?next():res.status(403).json({error:'للرئيس فقط'});
const tries={};
app.post('/api/login',wrap(async(req,res)=>{const ip=req.ip,n=Date.now();tries[ip]=(tries[ip]||[]).filter(t=>n-t<60000);
 if(tries[ip].length>=8)throw{status:429,message:'محاولات كثيرة، انتظر دقيقة'};tries[ip].push(n);
 const[c]=await q('select id from codes where hash=$1',[hs(req.body.code||'')]);if(!c)throw{status:401,message:'الكود غير صحيح'};
 const t=crypto.randomBytes(24).toString('hex');await q('insert into sessions(token,code_id) values($1,$2)',[t,c.id]);res.json({token:t})}));
app.post('/api/logout',auth,wrap(async(req,res)=>{await q('delete from sessions where token=$1',[req.headers.authorization.slice(7)]);res.json({ok:1})}));
app.get('/api/me',auth,(req,res)=>res.json({label:req.u.label,boss:req.u.is_boss,perms:req.u.perms,wrestler_id:req.u.wrestler_id}));
app.get('/api/data',auth,wrap(async(req,res)=>res.json({
 wrestlers:await q(`select w.*,(select label from codes where wrestler_id=w.id limit 1) owner,count(p.*) filter(where p.result='win')::int wins,count(p.*) filter(where p.result='loss')::int losses,count(p.*) filter(where p.result='draw')::int draws,count(p.result)::int total from wrestlers w left join match_participants p on p.wrestler_id=w.id group by w.id order by w.name`),
 shows:await q('select * from shows order by show_date desc nulls last,id desc'),
 matches:await q(`select m.*,coalesce((select json_agg(json_build_object('id',w.id,'name',w.name,'team',p.team,'result',p.result) order by p.team,w.name) from match_participants p join wrestlers w on w.id=p.wrestler_id where p.match_id=m.id),'[]'::json) players from matches m order by show_id,pos,id`),
 titles:await q(`select c.*,coalesce((select json_agg(json_build_object('id',r.id,'wid',r.wrestler_id,'name',w.name,'won',r.won,'lost',r.lost) order by r.won desc,r.id desc) from reigns r join wrestlers w on w.id=r.wrestler_id where r.title_id=c.id),'[]'::json) reigns from championships c order by c.name`)})));
const TB={wrestlers:['wrestlers',['name','brand']],shows:['shows',['name','show_date','status']],titles:['championships',['name','kind']]};
for(const k in TB){const[tb,cols]=TB[k];
 app.post('/api/'+k,auth,need(k),wrap(async(req,res)=>res.json((await q(`insert into ${tb}(${cols}) values(${cols.map((_,i)=>'$'+(i+1))}) returning *`,cols.map(c=>req.body[c]||null)))[0])));
 app.put('/api/'+k+'/:id',auth,need(k),wrap(async(req,res)=>res.json((await q(`update ${tb} set ${cols.map((c,i)=>c+'=$'+(i+1))} where id=$${cols.length+1} returning *`,[...cols.map(c=>req.body[c]||null),req.params.id]))[0])));
 app.delete('/api/'+k+'/:id',auth,need(k),wrap(async(req,res)=>{await q(`delete from ${tb} where id=$1`,[req.params.id]);res.json({ok:1})}));}
const setPlayers=async(id,ps)=>{await q('delete from match_participants where match_id=$1',[id]);for(const p of ps)await q('insert into match_participants(match_id,wrestler_id,team) values($1,$2,$3)',[id,p.id,p.team||0])};
app.post('/api/matches',auth,need('matches'),wrap(async(req,res)=>{const b=req.body;if(!b.type)throw{message:'نوع المباراة مطلوب'};
 const[{n}]=await q('select coalesce(max(pos),0)+1 n from matches where show_id=$1',[b.show_id]);
 const[m]=await q('insert into matches(show_id,pos,type,title_id,stipulation) values($1,$2,$3,$4,$5) returning *',[b.show_id,n,b.type,b.title_id||null,b.stipulation||'']);
 await setPlayers(m.id,b.players||[]);res.json(m)}));
app.put('/api/matches/:id',auth,need('matches'),wrap(async(req,res)=>{const b=req.body,[m]=await q('select status from matches where id=$1',[req.params.id]);
 if(!m||m.status==='done')throw{message:'لا يمكن تعديل مباراة منتهية'};
 await q('update matches set type=$1,title_id=$2,stipulation=$3 where id=$4',[b.type,b.title_id||null,b.stipulation||'',req.params.id]);await setPlayers(req.params.id,b.players||[]);res.json({ok:1})}));
app.delete('/api/matches/:id',auth,need('matches'),wrap(async(req,res)=>{await q('delete from matches where id=$1',[req.params.id]);res.json({ok:1})}));
app.post('/api/matches/:id/move',auth,need('matches'),wrap(async(req,res)=>{const d=+req.body.dir<0?-1:1,[m]=await q('select * from matches where id=$1',[req.params.id]);
 const[o]=await q(`select * from matches where show_id=$1 and pos${d<0?'<$2 order by pos desc':'>$2 order by pos'} limit 1`,[m.show_id,m.pos]);
 if(o){await q('update matches set pos=$1 where id=$2',[o.pos,m.id]);await q('update matches set pos=$1 where id=$2',[m.pos,o.id])}res.json({ok:1})}));
app.post('/api/matches/:id/result',auth,need('results'),wrap(async(req,res)=>{const id=+req.params.id,draw=!!req.body.draw,[m]=await q('select * from matches where id=$1',[id]);
 if(!m)throw{message:'المباراة غير موجودة'};if(m.status==='done')throw{message:'النتيجة مسجلة مسبقاً'};
 const ids=(await q('select wrestler_id from match_participants where match_id=$1',[id])).map(p=>p.wrestler_id);if(!ids.length)throw{message:'لا يوجد متسابقون'};
 const win=draw?[]:(req.body.winners||[]).map(Number).filter(w=>ids.includes(w));if(!draw&&!win.length)throw{message:'اختر الفائز أو التعادل'};
 await q(`update match_participants set result=case when $2::bool then 'draw' when wrestler_id=any($3::int[]) then 'win' else 'loss' end where match_id=$1`,[id,draw,win]);
 await q("update matches set status='done' where id=$1",[id]);
 if(m.title_id&&!draw){const cur=(await q('select wrestler_id from reigns where title_id=$1 and lost is null',[m.title_id])).map(r=>r.wrestler_id);
  if(!(cur.length&&win.every(w=>cur.includes(w)))){await q('update reigns set lost=current_date where title_id=$1 and lost is null',[m.title_id]);
   for(const w of win)await q('insert into reigns(title_id,wrestler_id,match_id) values($1,$2,$3)',[m.title_id,w,id])}}
 res.json({ok:1})}));
app.post('/api/titles/:id/champion',auth,need('titles'),wrap(async(req,res)=>{const ids=(req.body.ids||[]).map(Number);if(!ids.length)throw{message:'اختر البطل'};
 await q('update reigns set lost=current_date where title_id=$1 and lost is null',[req.params.id]);
 for(const w of ids)await q('insert into reigns(title_id,wrestler_id) values($1,$2)',[req.params.id,w]);res.json({ok:1})}));
app.post('/api/titles/:id/vacate',auth,need('titles'),wrap(async(req,res)=>{await q('update reigns set lost=current_date where title_id=$1 and lost is null',[req.params.id]);res.json({ok:1})}));
app.get('/api/codes',auth,boss,wrap(async(req,res)=>res.json(await q('select id,label,perms,is_boss,wrestler_id from codes order by id'))));
const cp=a=>(a||[]).filter(p=>PERMS.includes(p));
app.post('/api/codes',auth,boss,wrap(async(req,res)=>{const b=req.body,code=(b.code||'').trim()||'SWE-'+crypto.randomBytes(3).toString('hex');
 if(!b.label)throw{message:'اسم الكود مطلوب'};
 const[c]=await q('insert into codes(label,hash,perms,wrestler_id) values($1,$2,$3,$4) returning id,label',[b.label,hs(code),cp(b.perms),b.wrestler_id||null]);res.json({...c,code})}));
app.put('/api/codes/:id',auth,boss,wrap(async(req,res)=>{const b=req.body;await q('update codes set label=$1,perms=$2,wrestler_id=$3 where id=$4 and not is_boss',[b.label,cp(b.perms),b.wrestler_id||null,req.params.id]);res.json({ok:1})}));
app.delete('/api/codes/:id',auth,boss,wrap(async(req,res)=>{await q('delete from codes where id=$1 and not is_boss',[req.params.id]);res.json({ok:1})}));
app.put('/api/boss-code',auth,boss,wrap(async(req,res)=>{const c=(req.body.code||'').trim();if(c.length<4)throw{message:'الكود قصير'};
 await q('update codes set hash=$1 where is_boss',[hs(c)]);res.json({ok:1})}));
const SCHEMA=`create table if not exists wrestlers(id serial primary key,name text unique not null,brand text);
create table if not exists codes(id serial primary key,label text not null,hash text unique not null,perms text[] not null default '{}',is_boss bool not null default false,wrestler_id int references wrestlers on delete set null);
create unique index if not exists one_code_per_wrestler on codes(wrestler_id) where wrestler_id is not null;
create table if not exists sessions(token text primary key,code_id int not null references codes on delete cascade,created timestamptz default now());
create table if not exists shows(id serial primary key,name text not null,show_date date,status text default 'upcoming');
create table if not exists championships(id serial primary key,name text unique not null,kind text default 'singles');
create table if not exists matches(id serial primary key,show_id int not null references shows on delete cascade,pos int default 0,type text not null,title_id int references championships on delete set null,stipulation text default '',status text default 'scheduled');
create table if not exists match_participants(match_id int references matches on delete cascade,wrestler_id int references wrestlers on delete cascade,team int default 0,result text,primary key(match_id,wrestler_id));
create table if not exists reigns(id serial primary key,title_id int not null references championships on delete cascade,wrestler_id int not null references wrestlers on delete cascade,won date default current_date,lost date,match_id int)`;
(async()=>{await q(SCHEMA);
 if(!(await q('select 1 from codes where is_boss')).length){if(!process.env.BOSS_CODE)throw new Error('BOSS_CODE is required on first run');
  await q("insert into codes(label,hash,is_boss) values('الرئيس',$1,true)",[hs(process.env.BOSS_CODE)])}
 app.listen(process.env.PORT||8080,()=>console.log('SWE up'))})().catch(e=>{console.error(e);process.exit(1)});
