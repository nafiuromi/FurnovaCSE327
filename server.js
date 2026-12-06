require('dotenv').config();
const express = require('express');
const path = require('path');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const Database = require('better-sqlite3');

const app = express();
const db = new Database(path.join(__dirname, 'furnova.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL, role TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
  phone TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
  business TEXT, status TEXT NOT NULL DEFAULT 'Active',
  email_verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS otps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL, purpose TEXT NOT NULL, otp_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('Set a JWT_SECRET of at least 32 characters in your .env file.');
  process.exit(1);
}
const mailReady = !!(process.env.EMAIL_HOST && process.env.EMAIL_PORT && process.env.EMAIL_USER && process.env.EMAIL_PASS);
const transporter = mailReady ? nodemailer.createTransport({
  host: process.env.EMAIL_HOST, port: Number(process.env.EMAIL_PORT),
  secure: String(process.env.EMAIL_SECURE).toLowerCase() === 'true',
  auth: {user: process.env.EMAIL_USER, pass: process.env.EMAIL_PASS}
}) : null;

app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'20kb'}));
app.use('/api/', rateLimit({windowMs:15*60*1000, limit:100, standardHeaders:true, legacyHeaders:false}));
app.use(express.static(path.join(__dirname,'public')));

function cleanUser(u){
  return {id:u.id,name:u.name,role:u.role,email:u.email,phone:u.phone,business:u.business,status:u.status};
}
function auth(req,res,next){
  const token=(req.headers.authorization||'').replace(/^Bearer\s+/,'');
  try {req.user=jwt.verify(token,JWT_SECRET);next();}
  catch {res.status(401).json({message:'Please log in again.'});}
}
function adminOnly(req,res,next){
  if(req.user.role!=='Admin') return res.status(403).json({message:'Admin access required.'});
  next();
}
async function sendOtp(email,purpose){
  if(!transporter) throw new Error('Email is not configured. Ask the project administrator to configure SMTP in the .env file.');
  const otp=String(Math.floor(100000+Math.random()*900000));
  const otpHash=await bcrypt.hash(otp,10);
  db.prepare('DELETE FROM otps WHERE email=? AND purpose=?').run(email,purpose);
  db.prepare('INSERT INTO otps(email,purpose,otp_hash,expires_at) VALUES(?,?,?,?)')
    .run(email,purpose,otpHash,Date.now()+5*60*1000);
  await transporter.sendMail({
    from:process.env.EMAIL_FROM || process.env.EMAIL_USER,
    to:email,
    subject:purpose==='register'?'Verify your Furnova account':'Furnova password reset code',
    text:`Your Furnova verification code is ${otp}. It expires in 5 minutes. If you did not request this, ignore this email.`
  });
}
async function checkOtp(email,purpose,otp){
  const row=db.prepare('SELECT * FROM otps WHERE email=? AND purpose=? ORDER BY id DESC LIMIT 1').get(email,purpose);
  if(!row || row.expires_at<Date.now() || row.attempts>=5) return false;
  const valid=await bcrypt.compare(String(otp||''),row.otp_hash);
  if(!valid) db.prepare('UPDATE otps SET attempts=attempts+1 WHERE id=?').run(row.id);
  else db.prepare('DELETE FROM otps WHERE id=?').run(row.id);
  return valid;
}

app.post('/api/auth/register', async (req,res)=>{
  try {
    const {name,role,email,phone,password,business}=req.body||{};
    const allowed=['Customer','Seller','Delivery Agent'];
    if(!name||!allowed.includes(role)||!email||!phone||!password||password.length<8)
      return res.status(400).json({message:'Please complete all fields. Password must be at least 8 characters.'});
    const normalized=email.trim().toLowerCase();
    if(db.prepare('SELECT id FROM users WHERE email=? OR phone=?').get(normalized,phone.trim()))
      return res.status(409).json({message:'An account with this email or phone already exists.'});
    await sendOtp(normalized,'register');
    // Keep unverified registration details in a short-lived in-memory map would be lost on restart;
    // store the pending data in a dedicated table instead.
    const passwordHash=await bcrypt.hash(password,12);
    db.prepare(`CREATE TABLE IF NOT EXISTS pending_registrations (
      email TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, phone TEXT NOT NULL,
      password_hash TEXT NOT NULL, business TEXT, expires_at INTEGER NOT NULL
    )`).run();
    db.prepare('INSERT OR REPLACE INTO pending_registrations VALUES(?,?,?,?,?,?,?)')
      .run(normalized,name.trim(),role,phone.trim(),passwordHash,business||null,Date.now()+10*60*1000);
    res.json({message:'A 6-digit verification code has been sent to your email. It expires in 5 minutes.'});
  } catch(e){res.status(503).json({message:e.message});}
});
app.post('/api/auth/verify-registration', async (req,res)=>{
  try {
    const email=String(req.body.email||'').trim().toLowerCase();
    const pending=db.prepare('SELECT * FROM pending_registrations WHERE email=?').get(email);
    if(!pending || pending.expires_at<Date.now()) return res.status(400).json({message:'Registration expired. Please register again.'});
    if(!await checkOtp(email,'register',req.body.otp)) return res.status(400).json({message:'Invalid or expired OTP.'});
    const status=pending.role==='Customer'?'Active':'Pending Approval';
    const result=db.prepare(`INSERT INTO users(name,role,email,phone,password_hash,business,status,email_verified)
      VALUES(?,?,?,?,?,?,?,1)`).run(pending.name,pending.role,email,pending.phone,pending.password_hash,pending.business,status);
    db.prepare('DELETE FROM pending_registrations WHERE email=?').run(email);
    const user=cleanUser(db.prepare('SELECT * FROM users WHERE id=?').get(result.lastInsertRowid));
    const token=jwt.sign({id:user.id,role:user.role,email:user.email},JWT_SECRET,{expiresIn:'7d'});
    res.json({token,user});
  } catch(e){res.status(400).json({message:e.code==='SQLITE_CONSTRAINT_UNIQUE'?'Email or phone already registered.':'Could not verify account.'});}
});
app.post('/api/auth/login',async(req,res)=>{
  const identifier=String(req.body.identifier||'').trim().toLowerCase(), password=String(req.body.password||'');
  if(identifier===String(process.env.ADMIN_EMAIL||'').toLowerCase() && process.env.ADMIN_PASSWORD && password===process.env.ADMIN_PASSWORD){
    const user={id:0,name:'Furnova Admin',role:'Admin',email:process.env.ADMIN_EMAIL,phone:'',status:'Active'};
    return res.json({token:jwt.sign({id:0,role:'Admin',email:user.email},JWT_SECRET,{expiresIn:'8h'}),user});
  }
  const user=db.prepare('SELECT * FROM users WHERE lower(email)=? OR phone=?').get(identifier,identifier);
  if(!user || !await bcrypt.compare(password,user.password_hash)) return res.status(401).json({message:'Invalid email/phone or password.'});
  if(!user.email_verified) return res.status(403).json({message:'Please verify your email first.'});
  const safe=cleanUser(user);
  res.json({token:jwt.sign({id:user.id,role:user.role,email:user.email},JWT_SECRET,{expiresIn:'7d'}),user:safe});
});
app.post('/api/auth/forgot-password',async(req,res)=>{
  try {
    const email=String(req.body.email||'').trim().toLowerCase();
    const user=db.prepare('SELECT id FROM users WHERE email=?').get(email);
    if(user) await sendOtp(email,'reset');
    res.json({message:'If an account exists for that email, a password reset code has been sent.'});
  } catch(e){res.status(503).json({message:e.message});}
});
app.post('/api/auth/reset-password',async(req,res)=>{
  const email=String(req.body.email||'').trim().toLowerCase(), otp=req.body.otp, password=String(req.body.newPassword||'');
  if(password.length<8) return res.status(400).json({message:'Password must be at least 8 characters.'});
  const user=db.prepare('SELECT id FROM users WHERE email=?').get(email);
  if(!user || !await checkOtp(email,'reset',otp)) return res.status(400).json({message:'Invalid or expired OTP.'});
  const hash=await bcrypt.hash(password,12);
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash,user.id);
  res.json({message:'Password updated.'});
});
app.get('/api/admin/users',auth,adminOnly,(req,res)=>{
  const users=db.prepare('SELECT id,name,role,email,phone,business,status,created_at FROM users ORDER BY created_at DESC').all();
  res.json({users});
});
app.patch('/api/admin/users/:id/approve',auth,adminOnly,(req,res)=>{
  const result=db.prepare("UPDATE users SET status='Approved' WHERE id=? AND role IN ('Seller','Delivery Agent')").run(Number(req.params.id));
  if(!result.changes) return res.status(404).json({message:'Account not found.'});
  res.json({message:'Account approved.'});
});
app.get('/api/auth/me',auth,(req,res)=>{
  if(req.user.role==='Admin') return res.json({user:{id:0,name:'Furnova Admin',role:'Admin',email:req.user.email,status:'Active'}});
  const user=db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if(!user) return res.status(404).json({message:'Account not found.'});
  res.json({user:cleanUser(user)});
});
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`Furnova Sprint 1 running at http://localhost:${PORT}`));
