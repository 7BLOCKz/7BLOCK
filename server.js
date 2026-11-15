import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import pg from 'pg';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const { Pool } = pg;
const required = ['DATABASE_URL', 'JWT_SECRET', 'OWNER_EMAIL', 'OWNER_PASSWORD_HASH'];
for (const k of required) if (!process.env[k]) throw new Error(`Missing environment variable: ${k}`);
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false } });
const app = express();
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: false }));
app.use(cors({ origin: true, methods: ['GET','POST','PATCH','DELETE','OPTIONS'], allowedHeaders: ['Content-Type','Authorization'] }));
app.use(express.json({ limit: '2mb' }));
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use('/api/auth/', rateLimit({ windowMs: 15 * 60 * 1000, limit: 25, standardHeaders: 'draft-7', legacyHeaders: false }));

await pool.query(`
CREATE TABLE IF NOT EXISTS users (
 id BIGSERIAL PRIMARY KEY, name VARCHAR(60) NOT NULL, email VARCHAR(254) UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS projects (
 id BIGSERIAL PRIMARY KEY, name VARCHAR(100) NOT NULL, description TEXT NOT NULL DEFAULT '',
 link TEXT NOT NULL DEFAULT '', image TEXT NOT NULL DEFAULT '', privacy VARCHAR(10) NOT NULL DEFAULT 'Public',
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS project_likes (
 project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 value SMALLINT NOT NULL CHECK (value IN (-1,1)), PRIMARY KEY(project_id,user_id)
);
CREATE TABLE IF NOT EXISTS comments (
 id BIGSERIAL PRIMARY KEY, project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 parent_id BIGINT REFERENCES comments(id) ON DELETE CASCADE,
 body VARCHAR(1000) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`);

function tokenFor(user) { return jwt.sign({ sub: String(user.id), name: user.name, email: user.email, role: user.role || 'user' }, process.env.JWT_SECRET, { expiresIn: '7d' }); }
function auth(req,res,next) {
 const h=req.headers.authorization||''; const t=h.startsWith('Bearer ')?h.slice(7):'';
 try { if(!t) throw 0; req.user=jwt.verify(t,process.env.JWT_SECRET); next(); }
 catch { res.status(401).json({error:'Please log in again.'}); }
}
function owner(req,res,next) { if(req.user?.role!=='owner') return res.status(403).json({error:'Owner access required.'}); next(); }
function cleanText(v,max=1000) { return typeof v==='string' ? v.trim().slice(0,max) : ''; }
function validImage(v) { return !v || (typeof v==='string' && v.length<=1_500_000 && /^data:image\/(jpeg|png|webp);base64,/.test(v)); }

app.get('/api/health', (_req,res)=>res.json({ok:true,service:'7BLOCK API'}));
app.post('/api/auth/signup', async (req,res)=>{
 try {
  const name=cleanText(req.body?.name,60), email=cleanText(req.body?.email,254).toLowerCase(), password=req.body?.password;
  if(name.length<2 || !/^\S+@\S+\.\S+$/.test(email) || typeof password!=='string' || password.length<8 || password.length>100) return res.status(400).json({error:'Name, valid email and password (8-100 characters) are required.'});
  const hash=await bcrypt.hash(password,12);
  const q=await pool.query('INSERT INTO users(name,email,password_hash) VALUES($1,$2,$3) RETURNING id,name,email',[name,email,hash]);
  const user=q.rows[0]; res.status(201).json({token:tokenFor(user),user});
 } catch(e) { if(e.code==='23505') return res.status(409).json({error:'This email already has an account.'}); console.error(e); res.status(500).json({error:'Signup failed.'}); }
});
app.post('/api/auth/login', async (req,res)=>{
 try {
  const email=cleanText(req.body?.email,254).toLowerCase(), password=req.body?.password;
  const q=await pool.query('SELECT id,name,email,password_hash FROM users WHERE email=$1',[email]);
  if(!q.rowCount || typeof password!=='string' || !(await bcrypt.compare(password,q.rows[0].password_hash))) return res.status(401).json({error:'Email or password is incorrect.'});
  const {id,name}=q.rows[0], user={id,name,email}; res.json({token:tokenFor(user),user});
 } catch(e) { console.error(e); res.status(500).json({error:'Login failed.'}); }
});
app.post('/api/auth/owner', async (req,res)=>{
 const email=cleanText(req.body?.email,254).toLowerCase(), password=req.body?.password;
 if(email!==process.env.OWNER_EMAIL.toLowerCase() || typeof password!=='string' || !(await bcrypt.compare(password,process.env.OWNER_PASSWORD_HASH))) return res.status(401).json({error:'Owner email or password is incorrect.'});
 const user={id:0,name:'OWNER',email,role:'owner'}; res.json({token:tokenFor(user),user:{name:'OWNER',email,role:'owner'}});
});
app.get('/api/me',auth,(req,res)=>res.json({user:{name:req.user.name,email:req.user.email,role:req.user.role}}));

app.get('/api/projects', async (_req,res)=>{
 try {
  const q=await pool.query(`SELECT p.id,p.name,p.description,p.link,p.image,p.privacy,p.created_at,
   COUNT(l.user_id) FILTER (WHERE l.value=1)::int AS likes,
   COUNT(l.user_id) FILTER (WHERE l.value=-1)::int AS dislikes
   FROM projects p LEFT JOIN project_likes l ON l.project_id=p.id
   WHERE p.privacy='Public' GROUP BY p.id ORDER BY p.created_at DESC`);
  res.json({projects:q.rows});
 } catch(e){console.error(e);res.status(500).json({error:'Could not load projects.'});}
});
app.post('/api/projects',auth,owner,async(req,res)=>{
 const name=cleanText(req.body?.name,100), description=cleanText(req.body?.description,2000), link=cleanText(req.body?.link,2000), image=req.body?.image||'';
 if(!name) return res.status(400).json({error:'Project title is required.'});
 if(!validImage(image)) return res.status(400).json({error:'Thumbnail must be a JPG, PNG or WebP image under the size limit.'});
 try { const q=await pool.query(`INSERT INTO projects(name,description,link,image) VALUES($1,$2,$3,$4) RETURNING *`,[name,description,link,image]);res.status(201).json({project:q.rows[0]}); }
 catch(e){console.error(e);res.status(500).json({error:'Could not create project.'});}
});
app.patch('/api/projects/:id',auth,owner,async(req,res)=>{
 const id=Number(req.params.id), name=cleanText(req.body?.name,100), description=cleanText(req.body?.description,2000), link=cleanText(req.body?.link,2000), image=req.body?.image||'';
 if(!Number.isSafeInteger(id)||id<1||!name||!validImage(image)) return res.status(400).json({error:'Invalid project data.'});
 try { const q=await pool.query(`UPDATE projects SET name=$1,description=$2,link=$3,image=$4 WHERE id=$5 RETURNING *`,[name,description,link,image,id]); if(!q.rowCount)return res.status(404).json({error:'Project not found.'});res.json({project:q.rows[0]}); }
 catch(e){console.error(e);res.status(500).json({error:'Could not update project.'});}
});
app.delete('/api/projects/:id',auth,owner,async(req,res)=>{
 const id=Number(req.params.id); if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:'Invalid project ID.'});
 try { const q=await pool.query('DELETE FROM projects WHERE id=$1 RETURNING id',[id]);if(!q.rowCount)return res.status(404).json({error:'Project not found.'});res.json({ok:true}); }
 catch(e){console.error(e);res.status(500).json({error:'Could not delete project.'});}
});
app.post('/api/projects/:id/like',auth,async(req,res)=>{
 const id=Number(req.params.id), value=Number(req.body?.value); if(!Number.isSafeInteger(id)||id<1||![1,-1,0].includes(value))return res.status(400).json({error:'Invalid vote.'});
 try {
  if(value===0) await pool.query('DELETE FROM project_likes WHERE project_id=$1 AND user_id=$2',[id,req.user.sub]);
  else await pool.query(`INSERT INTO project_likes(project_id,user_id,value) VALUES($1,$2,$3) ON CONFLICT(project_id,user_id) DO UPDATE SET value=EXCLUDED.value`,[id,req.user.sub,value]);
  const q=await pool.query(`SELECT COUNT(*) FILTER(WHERE value=1)::int likes,COUNT(*) FILTER(WHERE value=-1)::int dislikes FROM project_likes WHERE project_id=$1`,[id]);res.json(q.rows[0]);
 } catch(e){console.error(e);res.status(500).json({error:'Could not save vote.'});}
});
app.get('/api/projects/:id/comments',async(req,res)=>{
 const id=Number(req.params.id);if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:'Invalid project ID.'});
 try { const q=await pool.query(`SELECT c.id,c.parent_id,c.body,c.created_at,u.name FROM comments c JOIN users u ON u.id=c.user_id WHERE c.project_id=$1 ORDER BY c.created_at ASC`,[id]);res.json({comments:q.rows}); }
 catch(e){console.error(e);res.status(500).json({error:'Could not load comments.'});}
});
app.post('/api/projects/:id/comments',auth,async(req,res)=>{
 const id=Number(req.params.id), body=cleanText(req.body?.body,1000), parent=req.body?.parentId?Number(req.body.parentId):null;
 if(!Number.isSafeInteger(id)||id<1||!body)return res.status(400).json({error:'Comment is required.'});
 try {
  if(parent){const p=await pool.query('SELECT id FROM comments WHERE id=$1 AND project_id=$2',[parent,id]);if(!p.rowCount)return res.status(400).json({error:'Reply target not found.'});}
  const q=await pool.query(`INSERT INTO comments(project_id,user_id,parent_id,body) VALUES($1,$2,$3,$4) RETURNING id,parent_id,body,created_at`,[id,req.user.sub,parent,body]);res.status(201).json({comment:{...q.rows[0],name:req.user.name}});
 } catch(e){console.error(e);res.status(500).json({error:'Could not post comment.'});}
});

app.use((err,_req,res,_next)=>{console.error(err);res.status(400).json({error:'Invalid request.'});});
const port=Number(process.env.PORT)||10000;
app.listen(port,'0.0.0.0',()=>console.log(`7BLOCK API listening on ${port}`));
