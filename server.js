const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'dragon-topup.sqlite');
fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
const db = new Database(DB_FILE);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT NOT NULL, name TEXT NOT NULL, description TEXT DEFAULT '', active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS packages (id INTEGER PRIMARY KEY AUTOINCREMENT, product_id INTEGER NOT NULL, label TEXT NOT NULL, price REAL NOT NULL, currency TEXT NOT NULL DEFAULT 'USD', FOREIGN KEY(product_id) REFERENCES products(id));
CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY AUTOINCREMENT, order_code TEXT UNIQUE NOT NULL, product_name TEXT NOT NULL, package_label TEXT NOT NULL, price REAL NOT NULL, currency TEXT NOT NULL, customer_name TEXT NOT NULL, email TEXT DEFAULT '', whatsapp TEXT NOT NULL, player_id TEXT DEFAULT '', server_id TEXT DEFAULT '', notes TEXT DEFAULT '', status TEXT DEFAULT 'Pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
`);
const count = db.prepare('SELECT COUNT(*) n FROM admins').get().n;
if (!count && process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
  db.prepare('INSERT INTO admins(username,password) VALUES(?,?)').run(process.env.ADMIN_USERNAME, process.env.ADMIN_PASSWORD);
}
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({limit:'100kb'}));
app.use(express.urlencoded({extended:false}));
app.use(session({
  secret: process.env.SESSION_SECRET || 'replace-this-development-secret-before-launch',
  resave:false, saveUninitialized:false,
  cookie:{httpOnly:true, sameSite:'lax', secure:process.env.NODE_ENV === 'production', maxAge: 8*60*60*1000}
}));
app.use(express.static(path.join(__dirname,'public')));
const auth = (req,res,next) => req.session.admin ? next() : res.status(401).json({error:'Unauthorized'});
app.get('/api/catalog', (req,res) => {
  const products = db.prepare('SELECT * FROM products WHERE active=1 ORDER BY category,name').all();
  const packages = db.prepare('SELECT * FROM packages ORDER BY price').all();
  res.json(products.map(p=>({...p, packages:packages.filter(x=>x.product_id===p.id)})));
});
app.post('/api/orders', (req,res) => {
  const {packageId, customerName, email='', whatsapp, playerId='', serverId='', notes=''} = req.body || {};
  if (!packageId || !customerName?.trim() || !whatsapp?.trim()) return res.status(400).json({error:'Please complete your name, WhatsApp and package.'});
  const pack = db.prepare(`SELECT pa.*, pr.name product_name FROM packages pa JOIN products pr ON pr.id=pa.product_id WHERE pa.id=? AND pr.active=1`).get(Number(packageId));
  if (!pack) return res.status(404).json({error:'Package not found.'});
  const code = 'DT' + Date.now().toString().slice(-8) + Math.floor(Math.random()*90+10);
  db.prepare(`INSERT INTO orders(order_code,product_name,package_label,price,currency,customer_name,email,whatsapp,player_id,server_id,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
    .run(code,pack.product_name,pack.label,pack.price,pack.currency,customerName.trim(),email.trim(),whatsapp.trim(),playerId.trim(),serverId.trim(),notes.trim());
  res.json({ok:true,orderCode:code});
});
app.post('/api/admin/login', (req,res) => {
  const {username,password} = req.body || {};
  const admin = db.prepare('SELECT * FROM admins WHERE username=? AND password=?').get(username,password);
  if (!admin) return res.status(401).json({error:'Invalid username or password'});
  req.session.admin = {id:admin.id, username:admin.username};
  res.json({ok:true,username:admin.username});
});
app.post('/api/admin/logout', auth, (req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/admin/me', auth, (req,res)=>res.json(req.session.admin));
app.get('/api/admin/orders', auth, (req,res)=>res.json(db.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 300').all()));
app.patch('/api/admin/orders/:id', auth, (req,res)=>{
  const allowed=['Pending','Processing','Completed','Cancelled'];
  if(!allowed.includes(req.body.status)) return res.status(400).json({error:'Invalid status'});
  db.prepare('UPDATE orders SET status=? WHERE id=?').run(req.body.status,Number(req.params.id));
  res.json({ok:true});
});
app.post('/api/admin/products', auth, (req,res)=>{
  const {category,name,description=''}=req.body||{};
  if(!category?.trim()||!name?.trim()) return res.status(400).json({error:'Category and product name are required'});
  const info=db.prepare('INSERT INTO products(category,name,description) VALUES(?,?,?)').run(category.trim(),name.trim(),description.trim());
  res.json({id:info.lastInsertRowid});
});
app.post('/api/admin/packages', auth, (req,res)=>{
  const {productId,label,price,currency='USD'}=req.body||{};
  if(!productId||!label?.trim()||!Number.isFinite(Number(price))||Number(price)<=0) return res.status(400).json({error:'Enter product, package and valid price'});
  const info=db.prepare('INSERT INTO packages(product_id,label,price,currency) VALUES(?,?,?,?)').run(Number(productId),label.trim(),Number(price),currency.trim().toUpperCase());
  res.json({id:info.lastInsertRowid});
});
app.get('/api/admin/products', auth, (req,res)=>res.json(db.prepare('SELECT * FROM products ORDER BY category,name').all()));
app.delete('/api/admin/products/:id', auth, (req,res)=>{
  const id=Number(req.params.id);
  db.prepare('DELETE FROM packages WHERE product_id=?').run(id);
  db.prepare('UPDATE products SET active=0 WHERE id=?').run(id);
  res.json({ok:true});
});
app.get('/health', (req,res)=>res.json({ok:true,app:'DRAGON TOPUP'}));
app.get('*', (req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`DRAGON TOPUP running on ${PORT}`));
