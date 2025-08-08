// server.js - Final backend (Express) with MongoDB, JWT auth, Razorpay sample, news proxy, company redirect
// Env vars needed for full functionality:
// MONGO_URI, JWT_SECRET, RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET, NEWSAPI_KEY
// Install: npm install express mongoose bcryptjs jsonwebtoken node-fetch razorpay body-parser cors
const express = require('express');
const path = require('path');
const fs = require('fs');
const fetch = require('node-fetch');
const Razorpay = require('razorpay');
const crypto = require('crypto');
const bodyParser = require('body-parser');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

const companies = JSON.parse(fs.readFileSync(path.join(__dirname,'companies.json')));

// MongoDB
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/emi_finance_final';
mongoose.connect(MONGO_URI, { useNewUrlParser:true, useUnifiedTopology:true }).then(()=>console.log('MongoDB connected')).catch(e=>console.warn('MongoDB connect error', e.message));

// Models
const UserSchema = new mongoose.Schema({ name:String, email:{type:String,unique:true}, passwordHash:String, createdAt:{type:Date,default:Date.now} });
const PaymentSchema = new mongoose.Schema({ userId:mongoose.Schema.Types.ObjectId, companyId:String, companyName:String, loanNumber:String, amountPaise:Number, currency:{type:String,default:'INR'}, razorpayOrderId:String, razorpayPaymentId:String, razorpaySignature:String, status:String, createdAt:{type:Date,default:Date.now} });
const User = mongoose.model('User', UserSchema);
const Payment = mongoose.model('Payment', PaymentSchema);

const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret';
function signToken(user){ return jwt.sign({id:user._id,email:user.email,name:user.name}, JWT_SECRET, {expiresIn:'7d'}); }
async function authMiddleware(req,res,next){
  const auth = req.headers['authorization'];
  if(!auth) return res.status(401).json({error:'Missing auth token'});
  const parts = auth.split(' ');
  if(parts.length!==2) return res.status(401).json({error:'Bad auth format'});
  const token = parts[1];
  try{
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = await User.findById(decoded.id).select('-passwordHash');
    if(!req.user) return res.status(401).json({error:'User not found'});
    next();
  }catch(e){ res.status(401).json({error:'Invalid token'}); }
}

// Razorpay
const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || '';
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || '';
let razorpay = null;
if(RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET){ razorpay = new Razorpay({ key_id: RAZORPAY_KEY_ID, key_secret: RAZORPAY_KEY_SECRET }); console.log('Razorpay configured'); } else { console.log('Razorpay not configured'); }

// Public endpoints
app.get('/api/companies', (req,res)=> res.json(companies));

app.get('/api/news', async (req,res)=>{
  const key = process.env.NEWSAPI_KEY || '';
  if(!key){ return res.json([{title:'Sample: No NEWSAPI_KEY set', source:'Sample', publishedAt:new Date().toISOString(), url:'#'}]); }
  try{
    const url = `https://newsapi.org/v2/top-headlines?country=in&category=business&pageSize=8&apiKey=${key}`;
    const r = await fetch(url);
    const j = await r.json();
    if(!j.articles) return res.json([]);
    const out = j.articles.map(a=>({title:a.title, source:a.source?.name||'', publishedAt:a.publishedAt, url:a.url}));
    res.json(out);
  }catch(e){ res.status(500).json({error:e.message}); }
});

// Auth
app.post('/api/register', async (req,res)=>{
  const { name,email,password } = req.body;
  if(!email || !password) return res.status(400).json({error:'Missing email or password'});
  try{
    const exists = await User.findOne({ email });
    if(exists) return res.status(400).json({error:'Email already registered'});
    const salt = await bcrypt.genSalt(10);
    const hash = await bcrypt.hash(password, salt);
    const user = await User.create({ name,email,passwordHash:hash });
    const token = signToken(user);
    res.json({ token, user:{ id:user._id, name:user.name, email:user.email } });
  }catch(e){ res.status(500).json({error:e.message}); }
});

app.post('/api/login', async (req,res)=>{
  const { email,password } = req.body;
  if(!email || !password) return res.status(400).json({error:'Missing email or password'});
  try{
    const user = await User.findOne({ email });
    if(!user) return res.status(400).json({error:'Invalid credentials'});
    const ok = await bcrypt.compare(password, user.passwordHash);
    if(!ok) return res.status(400).json({error:'Invalid credentials'});
    const token = signToken(user);
    res.json({ token, user:{ id:user._id, name:user.name, email:user.email } });
  }catch(e){ res.status(500).json({error:e.message}); }
});

app.get('/api/me', authMiddleware, (req,res)=> res.json({ user:{ id:req.user._id, name:req.user.name, email:req.user.email } }));

// Create order (Razorpay) and store payment record
app.post('/api/create-order', authMiddleware, async (req,res)=>{
  if(!razorpay) return res.status(500).json({error:'Razorpay not configured'});
  const { companyId, loanNumber, amountPaise } = req.body;
  if(!companyId || !loanNumber || !amountPaise) return res.status(400).json({error:'Missing fields'});
  const comp = companies.find(c=>c.id===companyId);
  if(!comp) return res.status(404).json({error:'Company not found'});
  try{
    const options = { amount: Number(amountPaise), currency:'INR', receipt:`rcpt_${Date.now()}`, payment_capture:1, notes:{ userId:String(req.user._id), companyId, loanNumber } };
    const order = await razorpay.orders.create(options);
    const payment = await Payment.create({ userId:req.user._id, companyId, companyName:comp.name, loanNumber, amountPaise:Number(amountPaise), currency:'INR', razorpayOrderId:order.id, status:'created' });
    res.json({ order, paymentId: payment._id, razorpayKey: RAZORPAY_KEY_ID });
  }catch(e){ res.status(500).json({error:e.message}); }
});

// Verify payment (frontend calls this after checkout)
app.post('/api/verify-payment', authMiddleware, async (req,res)=>{
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;
  if(!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) return res.status(400).json({error:'Missing fields'});
  const secret = process.env.RAZORPAY_KEY_SECRET || '';
  const generated = crypto.createHmac('sha256', secret).update(razorpay_order_id + '|' + razorpay_payment_id).digest('hex');
  if(generated !== razorpay_signature) return res.status(400).json({error:'Invalid signature'});
  const p = await Payment.findOneAndUpdate({ razorpayOrderId: razorpay_order_id }, { razorpayPaymentId: razorpay_payment_id, razorpaySignature: razorpay_signature, status:'paid' }, { new:true });
  res.json({ ok:true, payment: p });
});

// Webhook
app.post('/api/razorpay-webhook', bodyParser.raw({ type: 'application/json' }), async (req,res)=>{
  const secret = process.env.RAZORPAY_WEBHOOK_SECRET || '';
  const signature = req.headers['x-razorpay-signature'] || '';
  if(!secret){ return res.status(200).send('ok'); }
  const expected = crypto.createHmac('sha256', secret).update(req.body).digest('hex');
  if(expected !== signature) return res.status(400).send('invalid signature');
  const payload = JSON.parse(req.body.toString());
  try{
    if(payload.event === 'payment.captured' || payload.event === 'payment.authorized'){
      const orderId = payload.payload.payment.entity.order_id;
      await Payment.findOneAndUpdate({ razorpayOrderId: orderId }, { razorpayPaymentId: payload.payload.payment.entity.id, status:'paid' });
    }
  }catch(e){ console.warn('Webhook processing error', e.message); }
  res.status(200).send('ok');
});

// Redirect to company payment page (append loan if template has {loan})
app.post('/api/pay', async (req,res)=>{
  const { companyId, loanNumber } = req.body;
  if(!companyId || !loanNumber) return res.status(400).json({error:'Missing fields'});
  const comp = companies.find(c=>c.id===companyId);
  if(!comp) return res.status(404).json({error:'Company not found'});
  let url = comp.payment_url || comp.website || '#';
  if(url.includes('{loan}')) url = url.replace('{loan}', encodeURIComponent(loanNumber));
  else if(url.indexOf('?')===-1) url = url + '?loan=' + encodeURIComponent(loanNumber);
  else url = url + '&loan=' + encodeURIComponent(loanNumber);
  res.json({ redirectUrl: url });
});

// Get user payments
app.get('/api/payments', authMiddleware, async (req,res)=>{
  const list = await Payment.find({ userId: req.user._id }).sort({createdAt:-1}).limit(50);
  res.json(list);
});

app.listen(process.env.PORT || 3000, ()=> console.log('Server running on port', process.env.PORT || 3000));