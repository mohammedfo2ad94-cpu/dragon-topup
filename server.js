const express=require('express'),session=require('express-session'),helmet=require('helmet'),Database=require('better-sqlite3'),path=require('path'),fs=require('fs'),crypto=require('crypto');
const app=express();app.set('trust proxy',1);const PORT=process.env.PORT||8080,DB_FILE=process.env.DB_FILE||path.join(__dirname,'dragon-topup.sqlite');fs.mkdirSync(path.dirname(DB_FILE),{recursive:true});
const db=new Database(DB_FILE);db.pragma('journal_mode = WAL');db.pragma('foreign_keys = ON');
db.exec("CREATE TABLE IF NOT EXISTS app_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE IF NOT EXISTS sessions(sid TEXT PRIMARY KEY,sess TEXT NOT NULL,expired INTEGER NOT NULL);CREATE TABLE IF NOT EXISTS calculator_configs(product_id INTEGER PRIMARY KEY,enabled INTEGER NOT NULL DEFAULT 0,min_amount REAL NOT NULL DEFAULT 50,rate REAL NOT NULL DEFAULT 0,unit TEXT NOT NULL DEFAULT 'Coins',FOREIGN KEY(product_id) REFERENCES products(id));CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,password TEXT NOT NULL);CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY AUTOINCREMENT,category TEXT NOT NULL,name TEXT NOT NULL,description TEXT DEFAULT '',active INTEGER DEFAULT 1);CREATE TABLE IF NOT EXISTS packages(id INTEGER PRIMARY KEY AUTOINCREMENT,product_id INTEGER NOT NULL,label TEXT NOT NULL,price REAL NOT NULL,currency TEXT NOT NULL DEFAULT 'USD',FOREIGN KEY(product_id) REFERENCES products(id));CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY AUTOINCREMENT,order_code TEXT UNIQUE NOT NULL,product_name TEXT NOT NULL,package_label TEXT NOT NULL,price REAL NOT NULL,currency TEXT NOT NULL,customer_name TEXT NOT NULL,email TEXT DEFAULT '',whatsapp TEXT NOT NULL,player_id TEXT DEFAULT '',server_id TEXT DEFAULT '',notes TEXT DEFAULT '',status TEXT DEFAULT 'Pending',created_at TEXT DEFAULT CURRENT_TIMESTAMP)");
db.exec("CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,display_name TEXT DEFAULT '',created_at TEXT DEFAULT CURRENT_TIMESTAMP,last_login TEXT)");
db.exec("CREATE TABLE IF NOT EXISTS password_reset_tokens(id INTEGER PRIMARY KEY AUTOINCREMENT,customer_id INTEGER NOT NULL,token_hash TEXT NOT NULL UNIQUE,expires_at TEXT NOT NULL,used_at TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(customer_id) REFERENCES customers(id))");
if(!hasColumn('orders','user_id'))db.exec("ALTER TABLE orders ADD COLUMN user_id INTEGER REFERENCES customers(id)");
db.exec("CREATE INDEX IF NOT EXISTS idx_orders_user_id ON orders(user_id)");
function hasColumn(table,column){return db.prepare("PRAGMA table_info("+table+")").all().some(x=>x.name===column)}
if(!hasColumn('products','requires_player_id'))db.exec("ALTER TABLE products ADD COLUMN requires_player_id INTEGER NOT NULL DEFAULT 1");
if(!hasColumn('products','requires_server_id'))db.exec("ALTER TABLE products ADD COLUMN requires_server_id INTEGER NOT NULL DEFAULT 0");
if(!hasColumn('products','player_label'))db.exec("ALTER TABLE products ADD COLUMN player_label TEXT NOT NULL DEFAULT 'Player ID / Account ID'");
if(!hasColumn('products','server_label'))db.exec("ALTER TABLE products ADD COLUMN server_label TEXT NOT NULL DEFAULT 'Server / Region'");
if(!hasColumn('orders','payment_id'))db.exec("ALTER TABLE orders ADD COLUMN payment_id TEXT");
if(!hasColumn('orders','payment_status'))db.exec("ALTER TABLE orders ADD COLUMN payment_status TEXT NOT NULL DEFAULT 'not_created'");
if(!hasColumn('orders','payment_test_mode'))db.exec("ALTER TABLE orders ADD COLUMN payment_test_mode INTEGER NOT NULL DEFAULT 0");
if(!hasColumn('orders','payment_transaction_id'))db.exec("ALTER TABLE orders ADD COLUMN payment_transaction_id TEXT");
if(!hasColumn('orders','cost_amount'))db.exec("ALTER TABLE orders ADD COLUMN cost_amount REAL NOT NULL DEFAULT 0");
db.exec("CREATE TABLE IF NOT EXISTS daftar_webhook_deliveries(delivery_id TEXT PRIMARY KEY,event TEXT NOT NULL,payment_id TEXT NOT NULL,received_at TEXT DEFAULT CURRENT_TIMESTAMP)");
db.exec("CREATE TABLE IF NOT EXISTS order_events(id INTEGER PRIMARY KEY AUTOINCREMENT,order_id INTEGER NOT NULL,order_code TEXT NOT NULL,event TEXT NOT NULL,details TEXT DEFAULT '',created_at TEXT DEFAULT CURRENT_TIMESTAMP)");
db.exec("CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at);CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);CREATE INDEX IF NOT EXISTS idx_order_events_id ON order_events(id)");
db.prepare("UPDATE products SET requires_player_id=0 WHERE category='البطاقات الرقمية'").run();
if(!hasColumn('admins','role'))db.exec("ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'owner'");
if(!hasColumn('admins','active'))db.exec("ALTER TABLE admins ADD COLUMN active INTEGER NOT NULL DEFAULT 1");
if(!hasColumn('admins','password_hash'))db.exec("ALTER TABLE admins ADD COLUMN password_hash TEXT");
if(!hasColumn('admins','created_at')){db.exec("ALTER TABLE admins ADD COLUMN created_at TEXT");db.exec("UPDATE admins SET created_at=CURRENT_TIMESTAMP WHERE created_at IS NULL")}
if(!hasColumn('admins','created_by'))db.exec("ALTER TABLE admins ADD COLUMN created_by INTEGER");
if(!hasColumn('admins','must_change'))db.exec("ALTER TABLE admins ADD COLUMN must_change INTEGER NOT NULL DEFAULT 1");
db.exec("CREATE TABLE IF NOT EXISTS admin_audit(id INTEGER PRIMARY KEY AUTOINCREMENT,admin_id INTEGER,username TEXT NOT NULL,action TEXT NOT NULL,target TEXT DEFAULT '',created_at TEXT DEFAULT CURRENT_TIMESTAMP)");
function hashPassword(password){const salt=crypto.randomBytes(16).toString('hex');const hash=crypto.scryptSync(password,salt,64).toString('hex');return 'scrypt:'+salt+':'+hash}
function verifyPassword(password,stored){if(!stored)return false;if(stored.startsWith('scrypt:')){const parts=stored.split(':');const actual=crypto.scryptSync(password,parts[1],64);const expected=Buffer.from(parts[2],'hex');return actual.length===expected.length&&crypto.timingSafeEqual(actual,expected)}return stored===password}
db.prepare("SELECT id,password FROM admins WHERE password_hash IS NULL OR password_hash=''").all().forEach(a=>db.prepare("UPDATE admins SET password_hash=?,password='[migrated]' WHERE id=?").run(hashPassword(a.password),a.id));
db.prepare("UPDATE admins SET role='owner' WHERE role NOT IN ('owner','manager','staff')").run();
if(!db.prepare('SELECT COUNT(*) n FROM admins').get().n&&process.env.ADMIN_USERNAME&&process.env.ADMIN_PASSWORD){db.prepare('INSERT INTO admins(username,password,password_hash,role,active) VALUES(?,?,?,?,1)').run(process.env.ADMIN_USERNAME,'[managed]',hashPassword(process.env.ADMIN_PASSWORD),'owner')}


const bootstrapAccounts=process.env.BOOTSTRAP_ACCOUNTS;
if(bootstrapAccounts){
  try{
    const entries=JSON.parse(bootstrapAccounts);
    for(const item of entries){
      const username=String(item.username||'');
      const password=String(item.password||'');
      const role=String(item.role||'staff');
      if(!/^[A-Za-z0-9_.-]{4,32}$/.test(username)||password.length<14||!['owner','staff'].includes(role))throw new Error('Invalid bootstrap account');
      if(role==='owner'){
        const owner=db.prepare("SELECT id FROM admins WHERE role='owner' ORDER BY id LIMIT 1").get();
        if(owner)db.prepare("UPDATE admins SET username=?,password='[managed]',password_hash=?,must_change=1,active=1 WHERE id=?").run(username,hashPassword(password),owner.id);
        else db.prepare("INSERT INTO admins(username,password,password_hash,role,active,must_change) VALUES(?,'[managed]',?,'owner',1,1)").run(username,hashPassword(password));
      }else if(!db.prepare('SELECT id FROM admins WHERE username=?').get(username)){
        db.prepare("INSERT INTO admins(username,password,password_hash,role,active,must_change) VALUES(?,'[managed]',?,'staff',1,1)").run(username,hashPassword(password));
      }
    }
    console.log('Bootstrap accounts provisioned');
  }catch(e){console.error('Bootstrap account provisioning failed:',e.message);process.exit(1)}
}

const calculators={
'BIGO Live':{min:100.24,rate:0.9975,unit:'Diamonds'},
'Poppo Live':{min:52.08,rate:193.17,unit:'Coins'},
'Likee Live':{min:95.20,rate:1.05,unit:'Diamonds'},
'MICO Live':{min:204.96,rate:2.1702,unit:'Coins'},
'Tango Live':{min:55.44,rate:3.2506,unit:'Coins'},
'Chamet':{min:59.92,rate:105.49,unit:'Diamonds'},
'YoHo':{min:229.60,rate:157.05,unit:'Coins'},
'Yalla':{min:112.56,rate:4491.3,unit:'Gold'},
'WePlay':{min:337.12,rate:13.4264,unit:'Gold'},
'Hago':{min:92.96,rate:199.26,unit:'Diamonds'},
'SUGO':{min:87.92,rate:28.38,unit:'Coins'},
'SoulChill':{min:308,rate:7.895,unit:'Crystals'},
'StarMaker':{min:192.64,rate:1.687,unit:'Coins'},
'Litmatch':{min:240.80,rate:12.505,unit:'Diamonds'},
'Hakuna Live':{min:100.24,rate:1.13,unit:'Diamonds'},
'TikTok Coins':{min:250.88,rate:1.662,unit:'Coins'},
'Xena Live':{min:50,rate:160,unit:'Coins'}
};
const appIcons={
'BIGO Live':'https://play-lh.googleusercontent.com/wLqTIVC7lNNd9TqLd_AknfAzPf3GP8kH0LQ_L9pLPBhQL3JGx0DWIUiyn3wwmGrikdBronljeZKXAXt79LNPtg=w240-h480',
'Xena Live':'https://play-lh.googleusercontent.com/67LznToC42thuwsh8UMyj9DwWV6Pjltd_JXoyYw7fUF6K-X0rD-BbyXyRrBrDdDi9lNQ8wJzUkYhc_XFf14Kbg=w240-h480',
'Chamet':'https://play-lh.googleusercontent.com/vFQxLM8Pxairj7-b0EAhNGd1ztnqGXXFSEVJkr-ega6p351-EKCYcdno0EBLydf4IZ4dRPMq6vO-9bQkneszQw=w240-h480',
'Yalla':'https://play-lh.googleusercontent.com/eQYyiDwn5aHCvEpwW0O3OiecANKQeKhR-QAQOUqcrshnGxCsGSNEUrs3PrwgVdSbRWXD1W5vZHm6xZ6bck36Fw=w240-h480',
'Litmatch':'https://play-lh.googleusercontent.com/cxLVdtG_OHtv-HBtkxGChXqusNW8iuQZYJ6YT9e_hcNYgkRusHYFQcmJtDqxy6y2PK-UzCuTgPk1ME6tGgMOxaY=w240-h480',
'WePlay':'https://play-lh.googleusercontent.com/XTVmyW5YYls9GU5yz15WH7pmlKwHMvphji0c0DAEzINeWQEI3qaVVFBCOd9nl_2VqtXMNhhaqvhPnUHY8BKNHQ=w240-h480',
'Hago':'https://play-lh.googleusercontent.com/igfqct-vw4I87Eg9Mi8CMbQh2XzOyFfE551sFdx2ZOcz0Bv-ZBX9ChXRdBvrqJq8QUcE8nZOhMRjReiNy1CeQw=w240-h480',
'Poppo Live':'https://play-lh.googleusercontent.com/uxMEM4LC3Z-HMeReIkBNZ1wlpxRcBkwOZ-xIRH2IxsuNmezceugiPWOANSipi2JKXrIfVhSPaN4RPreWhJnX6A=w240-h480',
'Likee Live':'https://play-lh.googleusercontent.com/5kFm2Or1bHsU_OEZWkrWPWTBol5V5lMYbZieFg8E_8iXjuarqkb6PEQnKW84nD6KPGvLySi_XZfY90dA0aFL=w240-h480',
'MICO Live':'https://play-lh.googleusercontent.com/yDnZiDBszKXpyMqqcmONJrfv7u6UGrakxlPSqHrm2fICQAge3caJC59i27Go7k_ORi_UQ6ASYav-cNujPE4BHg=w240-h480',
'Tango Live':'https://play-lh.googleusercontent.com/X_q9qoZub_aLBjVppLpD5M2J4HF4xcFxvkKGKp4Suj53LzTFiFjj-1u3NQViixBe6Jp5p6cYkZyD0NDOV5WYZg=w240-h480',
'YoHo':'https://play-lh.googleusercontent.com/DwurZKy8M-beYIPEK7AdIFBUyTQkQrlLQtQLyjSDAv3VcTDHcb_LP8XCtQBRPx10nsWtCw0GiXe7GfLFHVYV2w=w240-h480',
'SUGO':'https://play-lh.googleusercontent.com/D81CX9WcYfG8lyqVh7pml2mG6KrGXHCiXiqACktAj0CCgd0mbV-wQ3q1iNy1CW6CQai6SJDaROK_X6Ej6_-IAg=w240-h480',
'SoulChill':'https://play-lh.googleusercontent.com/2CzmrbC4IbSEWQ_Vr_slE_B7CGHoyr7xkRSNzNDsh__i-3DTJ-xXgbQBDXe-7cUphjtrEKu_8x0SDJzSnXK4oQ=w240-h480',
'StarMaker':'https://play-lh.googleusercontent.com/fcFo4Yt5XaiKetmDIjbx0C2IiJT1lNzRvqBrEO4LbgQB_jYJksaNwvvLvWltJAuBCPprCmPEwTpbrJl_6TEOlXM=w240-h480',
'TikTok Coins':'https://play-lh.googleusercontent.com/2o7iuqPe-0msP3DvNhzoOgNo4eZ6GkL_RtGVeKyBn5UBQAW5cw-GW5V3wDOHB1yTQuqWzrFLFOv2u4_5ea1uhg=w240-h480'
};
const appNames=Object.keys(calculators);
function calcFor(name,amount){const cfg=db.prepare('SELECT c.min_amount min,c.rate rate,c.unit unit FROM calculator_configs c JOIN products p ON p.id=c.product_id WHERE p.name=? AND p.active=1 AND c.enabled=1').get(name);const value=Number(amount);if(!cfg||!Number.isFinite(value)||value<=0)throw new Error('الحاسبة غير متاحة لهذا التطبيق');if(value+0.0001<cfg.min)throw new Error('الحد الأدنى لهذا التطبيق '+cfg.min.toFixed(2)+' جنيه');return {amount:Number(value.toFixed(2)),quantity:Math.floor(value*cfg.rate),unit:cfg.unit};}

const seeds=[['شحن الألعاب','PUBG Mobile','ببجي موبايل'],['شحن الألعاب','Free Fire','فري فاير'],['شحن الألعاب','Mobile Legends','موبايل ليجندز'],['شحن الألعاب','Call of Duty Mobile','كول أوف ديوتي موبايل'],['شحن الألعاب','Roblox','روبلوكس'],['شحن الألعاب','Fortnite','فورتنايت'],['شحن الألعاب','Genshin Impact','جينشن إمباكت'],['شحن الألعاب','Clash of Clans','كلاش أوف كلانس'],['شحن الألعاب','Clash Royale','كلاش رويال'],['البطاقات الرقمية','PlayStation Store','بطاقات بلايستيشن'],['البطاقات الرقمية','Xbox Gift Cards','بطاقات إكس بوكس'],['البطاقات الرقمية','Steam Wallet','ستيم والت'],['البطاقات الرقمية','Google Play','جوجل بلاي'],['البطاقات الرقمية','Apple Gift Card','بطاقات آبل'],['البطاقات الرقمية','Nintendo eShop','نينتندو'],['التطبيقات والمنصات','TikTok Coins','عملات تيك توك'],['تطبيقات البث المباشر','Xena Live','زينا لايف'],['تطبيقات البث المباشر','BIGO Live','بيجو لايف'],['تطبيقات البث المباشر','Poppo Live','بوبو لايف'],['تطبيقات البث المباشر','Likee Live','لايكي لايف'],['تطبيقات البث المباشر','MICO Live','ميكو لايف'],['تطبيقات البث المباشر','Tango Live','تانجو لايف'],['تطبيقات البث المباشر','Chamet','شاميت'],['تطبيقات البث المباشر','YoHo','يوهو'],['برامج الصوت والدردشة','Yalla','يلا'],['برامج الصوت والدردشة','WePlay','وي بلاي'],['برامج الصوت والدردشة','Hago','هاجو'],['برامج الصوت والدردشة','SUGO','سوجو'],['برامج الصوت والدردشة','SoulChill','سول تشيل'],['برامج الصوت والدردشة','StarMaker','ستار ميكر'],['برامج الصوت والدردشة','Litmatch','ليتماتش'],['برامج الصوت والدردشة','Hakuna Live','هاكونا لايف'],['شحن الألعاب','Arena Breakout','أرينا بريك أوت'],['شحن الألعاب','Honor of Kings','هونر أوف كينجز'],['شحن الألعاب','League of Legends','ليج أوف ليجندز'],['شحن الألعاب','Minecraft','ماينكرافت'],['شحن الألعاب','EA SPORTS FC Mobile','إي إيه سبورتس إف سي موبايل'],['التطبيقات والمنصات','Discord Nitro','ديسكورد نيترو']];
const seed=db.transaction(function(){seeds.forEach(function(x){db.prepare("INSERT INTO products(category,name,description) SELECT ?,?,? WHERE NOT EXISTS(SELECT 1 FROM products WHERE name=?)").run(x[0],x[1],x[2],x[1])})});seed();
db.prepare("UPDATE products SET category='البث والدردشة' WHERE name IN ('TikTok Coins','Discord Nitro','Xena Live','BIGO Live','Poppo Live','Likee Live','MICO Live','Tango Live','Chamet','YoHo','Yalla','WePlay','Hago','SUGO','SoulChill','StarMaker','Litmatch','Hakuna Live')").run();
const seedCalc=db.transaction(function(){Object.entries(calculators).forEach(function(entry){const p=db.prepare('SELECT id FROM products WHERE name=?').get(entry[0]);if(p){const c=entry[1];db.prepare('INSERT OR IGNORE INTO calculator_configs(product_id,enabled,min_amount,rate,unit) VALUES(?,1,?,?,?)').run(p.id,c.min,c.rate,c.unit)}})});seedCalc();
const xenaProduct=db.prepare("SELECT id FROM products WHERE name='Xena Live' AND active=1").get();
if(xenaProduct){
 const addXenaPackage=db.prepare("INSERT INTO packages(product_id,label,price,currency) SELECT ?,?,?,'EGP' WHERE NOT EXISTS(SELECT 1 FROM packages WHERE product_id=? AND label=?)");
 const xenaQuantities=[10000,15000,20000,25000,30000,35000,40000,45000,50000,75000,100000,125000,150000,200000,250000,300000,350000,400000,450000,500000,550000,600000,650000,700000,750000,800000,850000,900000,950000,1000000,2000000,3000000,4000000,5000000,6000000,7000000,8000000,9000000,10000000];
 const addXenaPackages=db.transaction(function(){xenaQuantities.forEach(function(quantity){const label=quantity.toLocaleString('en-US')+' Coins';const price=Number((quantity/160).toFixed(2));addXenaPackage.run(xenaProduct.id,label,price,xenaProduct.id,label)})});
 addXenaPackages();
 db.prepare("UPDATE products SET requires_player_id=1,player_label='Xena ID' WHERE id=?").run(xenaProduct.id);
 db.prepare("UPDATE packages SET price=CAST((CAST(REPLACE(REPLACE(label,' Coins',''),',','') AS REAL)/160)+0.999999 AS INTEGER),currency='EGP' WHERE product_id=?").run(xenaProduct.id);
}

const packageSeeds={
'PUBG Mobile':[['60 UC',59],['325 UC (300+25)',299],['660 UC (600+60)',599],['1,800 UC (1,500+300)',1499],['3,850 UC (3,000+850)',2999],['8,100 UC (6,000+2,100)',5999]],
'Free Fire':[['100 Diamonds',59],['310 Diamonds',299],['520 Diamonds',479],['1,060 Diamonds',899],['2,180 Diamonds',1799],['5,600 Diamonds',4799]],
'Mobile Legends':[['Weekly Diamond Pass',119],['86 Diamonds',59],['172 Diamonds',119],['257 Diamonds',179],['706 Diamonds',599],['2,195 Diamonds',1799],['3,688 Diamonds',2999]],
'Call of Duty Mobile':[['88 CP',59],['460 CP',299],['960 CP',599],['2,600 CP',1499],['5,400 CP',2999],['11,600 CP',5999]],
'Roblox':[['80 Robux (App)',59],['400 Robux (App)',299],['500 Robux (Web)',299],['800 Robux (App)',599],['1,000 Robux (Web)',599],['2,000 Robux (Web)',1199],['5,250 Robux (Web)',2999],['11,000 Robux (Web)',5999]],
'Fortnite':[['800 V-Bucks',539],['2,400 V-Bucks',1379],['4,500 V-Bucks',2219],['12,500 V-Bucks',5399]],
'Genshin Impact':[['60 Genesis Crystals',59],['300 Genesis Crystals',299],['980 Genesis Crystals',899],['1,980 Genesis Crystals',1799],['3,280 Genesis Crystals',2999],['6,480 Genesis Crystals',5999],['Welkin Moon',299]],
'Clash of Clans':[['80 Gems',59],['500 Gems',299],['1,200 Gems',599],['2,500 Gems',1199],['6,500 Gems',2999],['14,000 Gems',5999],['Gold Pass',419]],
'Clash Royale':[['80 Gems',59],['500 Gems',299],['1,200 Gems',599],['2,500 Gems',1199],['6,500 Gems',2999],['14,000 Gems',5999],['Pass Royale',419]],
'Arena Breakout':[['66 Bonds (60+6)',59],['335 Bonds (310+25)',299],['675 Bonds (630+45)',599],['1,690 Bonds (1,580+110)',1499],['3,400 Bonds (3,200+200)',2999],['6,820 Bonds (6,500+320)',5999]],
'Honor of Kings':[['80 Tokens',59],['240 Tokens',179],['400 Tokens',299],['800 Tokens',599],['1,200 Tokens',899],['2,400 Tokens',1799],['4,000 Tokens',2999],['8,000 Tokens',5999]],
'League of Legends':[['650 RP',299],['1,385 RP',599],['2,800 RP',1199],['5,000 RP',2099],['7,200 RP',2999],['15,000 RP',5999]],
'Minecraft':[['320 Minecoins',119],['1,020 Minecoins',359],['1,720 Minecoins',599],['3,500 Minecoins',1199],['8,800 Minecoins',2999]],
'EA SPORTS FC Mobile':[['40 FC Points',59],['100 FC Points',119],['520 FC Points',299],['1,070 FC Points',599],['2,200 FC Points',1199],['5,750 FC Points',2999]],
'PlayStation Store':[['$10 Gift Card',600],['$25 Gift Card',1500],['$50 Gift Card',3000],['$100 Gift Card',6000]],
'Xbox Gift Cards':[['$10 Gift Card',600],['$25 Gift Card',1500],['$50 Gift Card',3000],['$100 Gift Card',6000]],
'Steam Wallet':[['$5 Wallet',300],['$10 Wallet',600],['$20 Wallet',1200],['$50 Wallet',3000],['$100 Wallet',6000]],
'Google Play':[['$10 Gift Card',600],['$25 Gift Card',1500],['$50 Gift Card',3000],['$100 Gift Card',6000]],
'Apple Gift Card':[['$10 Gift Card',600],['$25 Gift Card',1500],['$50 Gift Card',3000],['$100 Gift Card',6000]],
'Nintendo eShop':[['$10 Gift Card',600],['$20 Gift Card',1200],['$35 Gift Card',2100],['$50 Gift Card',3000]],
'TikTok Coins':[['350 Coins (Web)',219],['700 Coins (Web)',435],['1,400 Coins (Web)',869],['3,500 Coins (Web)',2172],['7,000 Coins (Web)',4343],['350 Coins (App approx)',300]],
'Discord Nitro':[['Nitro Basic (1 Month)',179],['Nitro (1 Month)',599],['Nitro Basic (1 Year)',1799],['Nitro (1 Year)',5999]],
'BIGO Live':[['100 Diamonds',59],['500 Diamonds',299],['1,000 Diamonds',599],['2,000 Diamonds',1199],['5,000 Diamonds',2999],['10,000 Diamonds',5999]],
'Poppo Live':[['20,000 Coins',134.40],['25,500 Coins',160.20],['43,500 Coins',264.00],['50,000 Coins',302.40],['83,000 Coins',504.00],['180,000 Coins',1131.60],['270,000 Coins',1700.40],['450,000 Coins',2842.80],['910,000 Coins',5740.80],['1,780,000 Coins',11340.00]],
'Likee Live':[['100 Diamonds',115.20],['210 Diamonds (Gift Card)',242.40],['420 Diamonds (Gift Card)',496.80],['500 Diamonds',576.00],['1,050 Diamonds (Gift Card)',1241.40],['2,100 Diamonds (Gift Card)',2451.60],['4,200 Diamonds (Gift Card)',4873.20],['10,000 Diamonds',11517.00],['20,000 Diamonds',23034.00]],
'MICO Live':[['88 Coins (Global)',45.60],['352 Coins (MENA)',55.80],['1,760 Coins (MENA)',277.80],['3,520 Coins (MENA)',555.60],['7,040 Coins (MENA)',1110.60],['10,560 Coins (MENA)',1666.20],['21,120 Coins (MENA)',3333.00],['31,680 Coins (MENA)',4999.20]],
'Tango Live':[['150 Coins',49.80],['300 Coins',93.60],['750 Coins',234.60],['1,500 Coins',475.20],['2,250 Coins',706.80],['3,750 Coins',1181.40],['7,500 Coins',2359.80],['15,000 Coins',4841.40],['30,000 Coins',10199.40],['37,500 Coins',12779.40]],
'Chamet':[['6,250 Diamonds',73.20],['18,750 Diamonds',190.80],['62,500 Diamonds',634.80],['187,500 Diamonds',1904.40],['625,000 Diamonds',6361.80],['1,875,000 Diamonds',20037.00],['3,750,000 Diamonds',40734.00],['6,250,000 Diamonds',68469.00]],
'YoHo':[['7,000 Coins',48.60],['35,000 Coins',252.60],['70,500 Coins',459.00],['353,000 Coins',2291.40],['708,000 Coins',4601.40]],
'Yalla':[['2,890 Golds (Card 25)',1383.00],['5,930 Golds (Card 50)',3029.40],['12,500 Golds (Card 100)',5534.40],['39,100 Golds (Card 300)',18379.80],['65,200 Golds (Card 500)',30633.00]],
'WePlay':[['3,000 Coins',409.20],['10,000 Coins',954.00],['50,000 Coins',3990.00],['500,000 Gold',41400.00]],
'Hago':[['9,000 Diamonds',60.00],['45,000 Diamonds',276.00],['75,000 Diamonds',460.20],['81,000 Diamonds',538.80],['180,000 Diamonds',1104.00],['330,000 Diamonds',2024.40],['395,000 Diamonds',2613.60],['915,000 Diamonds',6045.00],['2,722,000 Diamonds',17971.20]],
'SUGO':[['1,200 Coins',47.40],['2,400 Coins',94.20],['6,250 Coins',241.20],['12,500 Coins',483.00],['37,500 Coins',1449.00],['65,000 Coins',2456.40],['130,000 Coins',4907.40]],
'SoulChill':[['1,260 Crystals',163.20],['2,160 Crystals',229.20],['4,450 Crystals',472.20],['13,700 Crystals',1443.60],['23,500 Crystals',2448.00],['48,300 Crystals',5094.00]],
'StarMaker':[['60 Coins (+26 Bonus)',79.80],['420 Coins (+182 Bonus)',419.40],['600 Coins (+260 Bonus)',599.40],['1,200 Coins (+520 Bonus)',1199.40],['3,000 Coins (+1,300 Bonus)',2999.40],['6,000 Coins (+2,600 Bonus)',5999.40],['12,000 Coins (+5,200 Bonus)',11999.40],['30,000 Coins (+13,000 Bonus)',29999.40]],
'Litmatch':[['300 Diamonds',34.20],['1,000 Diamonds',99.60],['7,500 Diamonds',939.00],['15,000 Diamonds',1878.00],['20,000 Diamonds',2099.40],['48,000 Diamonds',5099.40]],
'Hakuna Live':[['100 Diamonds',119.40],['210 Diamonds',239.40],['580 Diamonds',569.40],['1,100 Diamonds',1380.00],['2,750 Diamonds',2940.00],['7,600 Diamonds',7860.00],['12,500 Diamonds',11879.40],['25,000 Diamonds',24299.40],['57,000 Diamonds',53999.40]]
};
const seedPackages=db.transaction(function(){
 Object.entries(packageSeeds).forEach(function(entry){
  const product=db.prepare('SELECT id FROM products WHERE name=?').get(entry[0]);
  if(!product)throw new Error('Missing seeded product: '+entry[0]);
  entry[1].forEach(function(item){
   const existing=db.prepare('SELECT id FROM packages WHERE product_id=? AND label=? ORDER BY id LIMIT 1').get(product.id,item[0]);
   if(existing)db.prepare("UPDATE packages SET price=?,currency='EGP' WHERE id=?").run(item[1],existing.id);
   else db.prepare("INSERT INTO packages(product_id,label,price,currency) VALUES(?,?,?,'EGP')").run(product.id,item[0],item[1]);
  });
 });
});
seedPackages();


let sessionSecret=process.env.SESSION_SECRET;if(!sessionSecret){let saved=db.prepare("SELECT value FROM app_settings WHERE key='session_secret'").get();if(!saved){sessionSecret=crypto.randomBytes(48).toString('hex');db.prepare("INSERT INTO app_settings(key,value) VALUES('session_secret',?)").run(sessionSecret)}else sessionSecret=saved.value;}
class SQLiteSessionStore extends session.Store{get(sid,cb){try{const row=db.prepare('SELECT sess,expired FROM sessions WHERE sid=?').get(sid);if(!row||row.expired<=Date.now()){if(row)db.prepare('DELETE FROM sessions WHERE sid=?').run(sid);return cb(null,null)}cb(null,JSON.parse(row.sess))}catch(e){cb(e)}}set(sid,sess,cb){try{const maxAge=sess.cookie&&sess.cookie.expires?new Date(sess.cookie.expires).getTime():Date.now()+28800000;db.prepare('INSERT INTO sessions(sid,sess,expired) VALUES(?,?,?) ON CONFLICT(sid) DO UPDATE SET sess=excluded.sess,expired=excluded.expired').run(sid,JSON.stringify(sess),maxAge);db.prepare('DELETE FROM sessions WHERE expired<=?').run(Date.now());if(cb)cb(null)}catch(e){if(cb)cb(e)}}destroy(sid,cb){try{db.prepare('DELETE FROM sessions WHERE sid=?').run(sid);if(cb)cb(null)}catch(e){if(cb)cb(e)}}touch(sid,sess,cb){this.set(sid,sess,cb)}}

const PUBLIC_DIR=path.join(__dirname,'public');fs.mkdirSync(PUBLIC_DIR,{recursive:true});
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'","'unsafe-inline'"],styleSrc:["'self'","'unsafe-inline'",'https://fonts.googleapis.com'],fontSrc:["'self'",'data:','https://fonts.gstatic.com'],imgSrc:["'self'",'data:','https://play-lh.googleusercontent.com','https://cdn.simpleicons.org'],connectSrc:["'self'"],objectSrc:["'none'"],baseUri:["'self'"],formAction:["'self'"],frameAncestors:["'none'"]}},referrerPolicy:{policy:'strict-origin-when-cross-origin'},crossOriginResourcePolicy:{policy:'same-origin'}}));
app.use(express.json({limit:'100kb',verify:function(req,res,buf){req.rawBody=Buffer.from(buf)}}));app.use(express.urlencoded({extended:false}));
app.use(session({store:new SQLiteSessionStore(),secret:sessionSecret,resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:'lax',secure:'auto',maxAge:28800000}}));
app.use(function(req,res,next){if(req.path==='/api/webhooks/daftar-cash')return next();if(!['POST','PUT','PATCH','DELETE'].includes(req.method))return next();if(!req.path.startsWith('/api/'))return next();const origin=req.get('origin');if(!origin)return res.status(403).json({error:'الطلب مرفوض: مصدر غير معروف'});try{if(new URL(origin).host!==req.get('host'))return res.status(403).json({error:'الطلب مرفوض: مصدر غير مطابق'})}catch(e){return res.status(403).json({error:'مصدر الطلب غير صالح'})}next()});
app.use('/assets',express.static(PUBLIC_DIR,{dotfiles:'deny',index:false,fallthrough:false,immutable:true,maxAge:'7d'}));
function sendRootFile(file){return function(req,res){res.sendFile(path.join(__dirname,file))}}
app.get('/',sendRootFile('index.html'));app.get('/index.html',sendRootFile('index.html'));app.get('/admin.html',sendRootFile('admin.html'));app.get('/contact.html',sendRootFile('contact.html'));
['privacy.html','terms.html','refunds.html','fulfillment.html','faq.html'].forEach(function(file){app.get('/'+file,sendRootFile(file))});
app.get('/prices.html',function(req,res){res.redirect('/?page=prices')});
app.get('/styles.css',sendRootFile('styles.css'));app.get('/app.js',sendRootFile('app.js'));app.get('/admin.js',sendRootFile('admin.js'));

app.get('/dragon-topup-image.png',function(req,res){res.type('image/png').sendFile(path.join(__dirname,'E2F4228C-15B2-4B83-8E76-CCF8A5D7D281.png'))});
app.get('/favicon.svg',function(req,res){res.sendFile(path.join(PUBLIC_DIR,'favicon.svg'))});
app.get('/robots.txt',function(req,res){res.type('text/plain').sendFile(path.join(PUBLIC_DIR,'robots.txt'))});
app.get('/sitemap.xml',function(req,res){res.type('application/xml').sendFile(path.join(PUBLIC_DIR,'sitemap.xml'))});
app.get('/site.webmanifest',function(req,res){res.type('application/manifest+json').sendFile(path.join(PUBLIC_DIR,'site.webmanifest'))});

const auth=function(req,res,next){if(!req.session.admin)return res.status(401).json({error:'يلزم تسجيل دخول الإدارة'});const a=db.prepare('SELECT id,username,role,active,must_change FROM admins WHERE id=?').get(req.session.admin.id);if(!a||!a.active){req.session.destroy(()=>{});return res.status(401).json({error:'الحساب موقوف أو غير موجود'})}req.admin=a;if(a.must_change&&req.path!=='/api/admin/me'&&req.path!=='/api/admin/first-login-update'&&req.path!=='/api/admin/logout')return res.status(403).json({error:'يجب تغيير اسم المستخدم وكلمة المرور أولاً',mustChange:true});next()};
const allow=function(){const roles=Array.from(arguments);return function(req,res,next){if(!req.admin||!roles.includes(req.admin.role))return res.status(403).json({error:'ليس لديك صلاحية لتنفيذ هذه العملية'});next()}};
function audit(req,action,target){db.prepare('INSERT INTO admin_audit(admin_id,username,action,target) VALUES(?,?,?,?)').run(req.admin.id,req.admin.username,action,String(target||''))}
app.get('/account.html',sendRootFile('account.html'));app.get('/account.js',sendRootFile('account.js'));
app.get('/api/auth/me',function(req,res){if(!req.session.customer)return res.json({authenticated:false});const u=db.prepare('SELECT id,email,display_name,created_at FROM customers WHERE id=?').get(req.session.customer.id);if(!u){delete req.session.customer;return res.json({authenticated:false})}res.json({authenticated:true,user:u})});
app.post('/api/auth/register',function(req,res){const b=req.body||{},email=String(b.email||'').trim().toLowerCase(),password=String(b.password||''),displayName=String(b.displayName||'').trim().slice(0,80);if(!/^\S+@\S+\.\S+$/.test(email)||email.length>160)return res.status(400).json({error:'اكتب بريدًا إلكترونيًا صحيحًا'});if(password.length<10)return res.status(400).json({error:'كلمة المرور يجب ألا تقل عن 10 أحرف'});if(!limitPublic('auth-register:'+req.ip,8,3600000))return res.status(429).json({error:'محاولات كثيرة. حاول لاحقًا.'});try{const result=db.prepare('INSERT INTO customers(email,password_hash,display_name) VALUES(?,?,?)').run(email,hashPassword(password),displayName);req.session.regenerate(err=>{if(err)return res.status(500).json({error:'تعذر بدء الجلسة'});req.session.customer={id:result.lastInsertRowid};req.session.cookie.maxAge=b.remember?30*24*60*60*1000:8*60*60*1000;req.session.save(e=>e?res.status(500).json({error:'تعذر حفظ الجلسة'}):res.json({ok:true}))})}catch(e){if(String(e.message).includes('UNIQUE'))return res.status(409).json({error:'هذا البريد مسجل بالفعل. سجل الدخول بدلًا من ذلك.'});res.status(500).json({error:'تعذر إنشاء الحساب'})}});
app.post('/api/auth/login',function(req,res){const b=req.body||{},email=String(b.email||'').trim().toLowerCase(),password=String(b.password||'');if(!limitPublic('auth-login:'+req.ip,15,900000))return res.status(429).json({error:'محاولات تسجيل كثيرة. حاول بعد قليل.'});const u=db.prepare('SELECT id,email,password_hash FROM customers WHERE email=?').get(email);if(!u||!verifyPassword(password,u.password_hash))return res.status(401).json({error:'البريد الإلكتروني أو كلمة المرور غير صحيحة'});db.prepare('UPDATE customers SET last_login=CURRENT_TIMESTAMP WHERE id=?').run(u.id);req.session.regenerate(err=>{if(err)return res.status(500).json({error:'تعذر بدء الجلسة'});req.session.customer={id:u.id};req.session.cookie.maxAge=b.remember?30*24*60*60*1000:8*60*60*1000;req.session.save(e=>e?res.status(500).json({error:'تعذر حفظ الجلسة'}):res.json({ok:true}))})});

app.post('/api/auth/forgot-password',async function(req,res){
 const email=String((req.body||{}).email||'').trim().toLowerCase();
 if(!/^\S+@\S+\.\S+$/.test(email)||email.length>160)return res.status(400).json({error:'اكتب بريدًا إلكترونيًا صحيحًا'});
 if(!limitPublic('auth-forgot:'+req.ip,5,3600000))return res.status(429).json({error:'طلبات كثيرة. حاول بعد ساعة.'});
 const apiKey=process.env.RESEND_API_KEY,from=process.env.MAIL_FROM,base=(process.env.PUBLIC_URL||('https://'+req.get('host'))).replace(/\/$/,'');
 if(!apiKey||!from)return res.status(503).json({error:'خدمة إرسال البريد لم تُفعّل بعد.'});
 const customer=db.prepare('SELECT id,email FROM customers WHERE email=?').get(email);
 if(!customer)return res.json({ok:true,message:'إذا كان البريد مسجلًا، ستصلك رسالة استعادة خلال دقائق.'});
 const rawToken=randomToken(32),tokenHash=crypto.createHash('sha256').update(rawToken).digest('hex');
 db.prepare('UPDATE password_reset_tokens SET used_at=CURRENT_TIMESTAMP WHERE customer_id=? AND used_at IS NULL').run(customer.id);
 db.prepare('INSERT INTO password_reset_tokens(customer_id,token_hash,expires_at) VALUES(?,?,?)').run(customer.id,tokenHash,new Date(Date.now()+30*60*1000).toISOString());
 const link=base+'/account.html?mode=reset&token='+encodeURIComponent(rawToken);
 try{
  const mail=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+apiKey,'Content-Type':'application/json'},body:JSON.stringify({from,to:[customer.email],subject:'استعادة كلمة مرور DRAGON TOPUP',html:'<div dir="rtl" style="font-family:Arial,sans-serif;color:#222;line-height:1.8"><h2>استعادة كلمة المرور</h2><p>اضغط على الرابط التالي لتعيين كلمة مرور جديدة لحسابك في DRAGON TOPUP. الرابط صالح لمدة 30 دقيقة ويستخدم مرة واحدة.</p><p><a href="'+link+'" style="display:inline-block;background:#c9a45c;color:#111;padding:12px 22px;border-radius:8px;text-decoration:none">تعيين كلمة مرور جديدة</a></p><p>إذا لم تطلب الاستعادة، تجاهل هذه الرسالة.</p></div>'})});
  if(!mail.ok){const detail=await mail.text();console.error('Password reset email failed:',mail.status,detail.slice(0,300));db.prepare('UPDATE password_reset_tokens SET used_at=CURRENT_TIMESTAMP WHERE token_hash=?').run(tokenHash);return res.status(502).json({error:'تعذر إرسال رسالة الاستعادة. حاول لاحقًا.'})}
  res.json({ok:true,message:'إذا كان البريد مسجلًا، ستصلك رسالة استعادة خلال دقائق.'});
 }catch(e){db.prepare('UPDATE password_reset_tokens SET used_at=CURRENT_TIMESTAMP WHERE token_hash=?').run(tokenHash);console.error('Password reset email error:',e.message);res.status(502).json({error:'تعذر إرسال رسالة الاستعادة. حاول لاحقًا.'})}
});
app.post('/api/auth/reset-password',function(req,res){
 const b=req.body||{},token=String(b.token||''),password=String(b.password||'');
 if(token.length<32||token.length>200)return res.status(400).json({error:'رابط الاستعادة غير صالح أو منتهي.'});
 if(password.length<10)return res.status(400).json({error:'كلمة المرور يجب ألا تقل عن 10 أحرف'});
 if(!limitPublic('auth-reset:'+req.ip,10,3600000))return res.status(429).json({error:'محاولات كثيرة. حاول لاحقًا.'});
 const tokenHash=crypto.createHash('sha256').update(token).digest('hex');
 const record=db.prepare('SELECT id,customer_id FROM password_reset_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>?').get(tokenHash,new Date().toISOString());
 if(!record)return res.status(400).json({error:'رابط الاستعادة غير صالح أو منتهي. اطلب رابطًا جديدًا.'});
 const update=db.transaction(function(){
  db.prepare('UPDATE customers SET password_hash=? WHERE id=?').run(hashPassword(password),record.customer_id);
  db.prepare('UPDATE password_reset_tokens SET used_at=CURRENT_TIMESTAMP WHERE customer_id=? AND used_at IS NULL').run(record.customer_id);
 });
 update();
 res.json({ok:true,message:'تم تغيير كلمة المرور بنجاح. يمكنك تسجيل الدخول الآن.'});
});

app.post('/api/auth/logout',function(req,res){delete req.session.customer;req.session.save(()=>res.json({ok:true}))});
app.get('/api/customer/orders',function(req,res){if(!req.session.customer)return res.status(401).json({error:'سجل الدخول أولًا'});const rows=db.prepare('SELECT order_code,product_name,package_label,price,currency,status,created_at FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 200').all(req.session.customer.id);res.json({orders:rows})});
app.get('/api/auth/providers',function(req,res){res.json({google:!!(process.env.GOOGLE_CLIENT_ID&&process.env.GOOGLE_CLIENT_SECRET),facebook:!!(process.env.FACEBOOK_APP_ID&&process.env.FACEBOOK_APP_SECRET)})});
function oauthBase(req){return (process.env.PUBLIC_URL||((req.secure?'https':'http')+'://'+req.get('host'))).replace(/\/$/,'')}
function startOAuth(req,res,provider){const google=provider==='google',clientId=google?process.env.GOOGLE_CLIENT_ID:process.env.FACEBOOK_APP_ID;if(!clientId)return res.status(503).send('تسجيل '+provider+' غير مفعّل بعد.');const state=randomToken(24);req.session.oauthState={provider,state};const redirect=oauthBase(req)+(google?'/auth/google/callback':'/api/auth/facebook/callback');const target=google?new URL('https://accounts.google.com/o/oauth2/v2/auth'):new URL('https://www.facebook.com/v20.0/dialog/oauth');target.searchParams.set('client_id',clientId);target.searchParams.set('redirect_uri',redirect);target.searchParams.set('response_type','code');target.searchParams.set('state',state);target.searchParams.set('scope',google?'openid email profile':'email,public_profile');res.redirect(target.toString())}
async function finishOAuth(req,res,provider){try{const state=String(req.query.state||''),saved=req.session.oauthState;if(!saved||saved.provider!==provider||!state||state!==saved.state)throw new Error('OAuth state mismatch');delete req.session.oauthState;const google=provider==='google',redirect=oauthBase(req)+(google?'/auth/google/callback':'/api/auth/facebook/callback'),clientId=google?process.env.GOOGLE_CLIENT_ID:process.env.FACEBOOK_APP_ID,secret=google?process.env.GOOGLE_CLIENT_SECRET:process.env.FACEBOOK_APP_SECRET;if(!clientId||!secret)throw new Error('Provider not configured');const tokenUrl=google?'https://oauth2.googleapis.com/token':'https://graph.facebook.com/v20.0/oauth/access_token';const tokenParams=new URLSearchParams({client_id:clientId,client_secret:secret,code:String(req.query.code||''),redirect_uri:redirect,grant_type:'authorization_code'});const tokenResponse=google?await fetch(tokenUrl,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:tokenParams}):await fetch(tokenUrl+'?'+tokenParams.toString());const token=await tokenResponse.json();if(!tokenResponse.ok||!token.access_token)throw new Error('Token exchange failed');let profile;if(google){const p=await fetch('https://openidconnect.googleapis.com/v1/userinfo',{headers:{Authorization:'Bearer '+token.access_token}});profile=await p.json()}else{const p=await fetch('https://graph.facebook.com/me?fields=id,name,email&access_token='+encodeURIComponent(token.access_token));profile=await p.json()}const email=String(profile.email||'').trim().toLowerCase();if((google&&profile.email_verified!==true)||!/^\S+@\S+\.\S+$/.test(email))throw new Error('Provider did not return a verified email');let user=db.prepare('SELECT id FROM customers WHERE email=?').get(email);if(!user){const randomPassword=randomToken(48);const result=db.prepare('INSERT INTO customers(email,password_hash,display_name) VALUES(?,?,?)').run(email,hashPassword(randomPassword),String(profile.name||'').slice(0,80));user={id:result.lastInsertRowid}}req.session.regenerate(err=>{if(err)return res.redirect('/account.html?oauth=error');req.session.customer={id:user.id};req.session.cookie.maxAge=30*24*60*60*1000;req.session.save(()=>res.redirect('/account.html'))})}catch(e){console.error('Customer OAuth failed:',e.message);res.redirect('/account.html?oauth=error')}}
app.get('/api/auth/google',function(req,res){startOAuth(req,res,'google')});app.get('/api/auth/google/callback',function(req,res){finishOAuth(req,res,'google')});app.get('/auth/google/callback',function(req,res){finishOAuth(req,res,'google')});
app.get('/api/auth/facebook',function(req,res){startOAuth(req,res,'facebook')});app.get('/api/auth/facebook/callback',function(req,res){finishOAuth(req,res,'facebook')});

app.get('/api/catalog',function(req,res){const ps=db.prepare("SELECT * FROM products WHERE active=1 ORDER BY category,name").all(),packs=db.prepare('SELECT id,product_id,label,price,currency FROM packages ORDER BY id').all();res.json(ps.map(function(p){const key=p.category==='شحن الألعاب'?'games':p.category==='البطاقات الرقمية'?'cards':'apps';const isApp=key==='apps';const calc=db.prepare('SELECT enabled FROM calculator_configs WHERE product_id=?').get(p.id);return Object.assign({},p,{categoryKey:key,category:isApp?'التطبيقات الصوتية والدردشة والبث المباشر':p.category,icon:appIcons[p.name]||'',calculator:!!(calc&&calc.enabled),packages:packs.filter(function(x){return x.product_id===p.id})})}))});
// EGP is the store's source-of-truth currency.
async function getEgpCurrencyRates(){const key='currency_rates_egp_v1',row=db.prepare('SELECT value FROM app_settings WHERE key=?').get(key);let cached=null;try{cached=row?JSON.parse(row.value):null}catch(e){}const now=Date.now();if(cached&&cached.rates&&cached.rates.EGP===1&&Number(cached.nextUpdateUnix||0)*1000>now)return cached;try{const response=await fetch('https://open.er-api.com/v6/latest/USD',{signal:AbortSignal.timeout(12000)});if(!response.ok)throw new Error('Exchange rate provider HTTP '+response.status);const data=await response.json(),egpPerUsd=Number(data&&data.rates&&data.rates.EGP);if(data.result!=='success'||!Number.isFinite(egpPerUsd)||egpPerUsd<=0)throw new Error('Invalid EGP exchange rate');const rates={EGP:1};Object.entries(data.rates).forEach(([code,perUsd])=>{const value=Number(perUsd);if(/^[A-Z]{3}$/.test(code)&&Number.isFinite(value)&&value>0)rates[code]=value/egpPerUsd});const result={base:'EGP',rates,updatedAt:data.time_last_update_utc||new Date().toISOString(),nextUpdateUnix:Number(data.time_next_update_unix)||Math.floor(now/1000)+86400,source:'ExchangeRate-API'};db.prepare('INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(key,JSON.stringify(result));return result}catch(error){if(cached&&cached.rates&&cached.rates.EGP===1)return Object.assign({},cached,{stale:true});throw error}}
app.get('/api/currency-rates',async function(req,res){try{res.set('Cache-Control','public, max-age=1800');res.json(await getEgpCurrencyRates())}catch(e){res.status(503).json({error:'تعذر تحديث أسعار العملات حاليًا',base:'EGP',rates:{EGP:1},stale:true})}});
app.get('/api/calculators',function(req,res){res.json(db.prepare("SELECT p.id,p.name,c.min_amount min,c.unit,c.enabled FROM calculator_configs c JOIN products p ON p.id=c.product_id WHERE p.active=1 AND c.enabled=1 ORDER BY p.name").all().map(function(x){return Object.assign(x,{icon:appIcons[x.name]||''})}))});
const publicLimits=new Map();function limitPublic(key,max,windowMs){const now=Date.now(),x=publicLimits.get(key)||{count:0,start:now};if(now-x.start>windowMs){x.count=0;x.start=now}x.count++;publicLimits.set(key,x);return x.count<=max}
app.post('/api/calculate',function(req,res){if(!limitPublic('calc:'+req.ip,50,600000))return res.status(429).json({error:'طلبات كثيرة. حاول بعد قليل.'});try{const b=req.body||{},p=db.prepare('SELECT name FROM products WHERE id=? AND active=1').get(Number(b.productId));if(!p||!calculators[p.name])return res.status(404).json({error:'الحاسبة غير متاحة لهذا التطبيق'});const result=calcFor(p.name,b.amount);res.json(result)}catch(e){res.status(400).json({error:e.message})}});
app.post('/api/orders',async function(req,res){
if(!req.session.customer)return res.status(401).json({error:'سجل الدخول لإتمام الطلب'});
if(!limitPublic('order:'+req.ip,5,600000))return res.status(429).json({error:'تم تجاوز عدد الطلبات المسموح. حاول بعد قليل.'});
const b=req.body||{},name=String(b.customerName||''),wa=String(b.whatsapp||'');
if(Array.isArray(b.cart)){
 const lines=[];let total=0;
 if(!b.cart.length||b.cart.length>30)return res.status(400).json({error:'السلة فارغة أو تحتوي عناصر أكثر من المسموح'});
 if(name.trim().length<2||name.length>100||wa.trim().length<6||wa.length>40)return res.status(400).json({error:'راجع الاسم ورقم واتساب'});
 if(String(b.notes||'').length>1000)return res.status(400).json({error:'الملاحظات أطول من المسموح'});
 for(const item of b.cart){
  let product=null,productName='',label='',price=0,playerId=String(item.playerId||'').trim(),serverId=String(item.serverId||'').trim(),currency='EGP';
  if(item.type==='calc'){
   product=db.prepare('SELECT * FROM products WHERE id=? AND active=1').get(Number(item.productId));
   if(!product)return res.status(404).json({error:'أحد التطبيقات في السلة غير موجود'});
   let q;try{q=calcFor(product.name,item.amount)}catch(e){return res.status(400).json({error:e.message})}
   productName=product.name;label=q.quantity.toLocaleString('en-US')+' '+q.unit+' — شحن '+q.amount.toFixed(2)+' EGP';price=q.amount;
  }else{
   const pack=db.prepare('SELECT pa.*,pr.name product_name,pr.id product_id,pr.requires_player_id,pr.requires_server_id,pr.player_label,pr.server_label FROM packages pa JOIN products pr ON pr.id=pa.product_id WHERE pa.id=? AND pr.active=1').get(Number(item.packageId));
   if(!pack)return res.status(404).json({error:'إحدى الباقات في السلة لم تعد متاحة'});
   product=pack;productName=pack.product_name;label=pack.label;price=Number(pack.price);currency=String(pack.currency||'EGP').toUpperCase();
  }
  if(product.requires_player_id&&!playerId)return res.status(400).json({error:(product.player_label||'Player ID')+' مطلوب للمنتج '+productName});
  if(product.requires_server_id&&!serverId)return res.status(400).json({error:(product.server_label||'Server')+' مطلوب للمنتج '+productName});
  if(!Number.isFinite(price)||price<=0)return res.status(400).json({error:'لا يمكن إضافة منتج بدون سعر مؤكد إلى سلة الدفع: '+productName});
  if(currency!=='EGP')return res.status(400).json({error:'السلة حاليًا تقبل الجنيه المصري فقط؛ لا يمكن خلط العملات في فاتورة واحدة.'});
  total+=price;lines.push({productName,packageLabel:label,price,currency,playerId:playerId.slice(0,120),serverId:serverId.slice(0,120)});
 }
 if(!Number.isFinite(total)||total<=0||total>1000000)return res.status(400).json({error:'إجمالي السلة غير صالح'});
 const apiKey=String(process.env.DAFTAR_API_KEY||'').trim(),webhookSecret=String(process.env.DAFTAR_WEBHOOK_SECRET||'').trim();
 if(!apiKey||!webhookSecret)return res.status(503).json({error:'بوابة الدفع غير مهيأة على السيرفر'});
 const code='DT'+crypto.randomBytes(10).toString('hex').toUpperCase(),email=db.prepare('SELECT email FROM customers WHERE id=?').get(req.session.customer.id).email;
 const summary=lines.map(x=>x.productName+' — '+x.packageLabel).join(' | ');
 const notes=JSON.stringify({cartItems:lines,customerNotes:String(b.notes||'').trim()});
 const ins=db.prepare('INSERT INTO orders(order_code,product_name,package_label,price,currency,customer_name,email,whatsapp,player_id,server_id,notes,user_id,payment_status,payment_test_mode) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)').run(code,'سلة متعددة المنتجات',summary.slice(0,1000),Number(total.toFixed(2)), 'EGP',name.trim(),email,wa.trim(),'','',notes,req.session.customer.id,'creating',apiKey.startsWith('vc_test_')?1:0);
 db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(ins.lastInsertRowid,code,'created',JSON.stringify({items:lines.length,total}));
 try{
  const base=(process.env.PUBLIC_URL||('https://'+req.get('host'))).replace(/\/$/,'');
  const gateway=await fetch('https://daftarcash.com/api/v1/payments/create/',{method:'POST',headers:{'Content-Type':'application/json','X-Merchant-Key':apiKey},body:JSON.stringify({amount:Number(total.toFixed(2)),merchant_order_id:code,redirect_url:base+'/account.html?payment=return&order='+encodeURIComponent(code),cancel_url:base+'/?page=categories',customer_phone:wa.trim(),customer_email:email,lang:'ar'}),signal:AbortSignal.timeout(15000)});
  const payload=await gateway.json().catch(()=>({}));if(!gateway.ok||!payload.success||!payload.data||!payload.data.checkout_url||!payload.data.payment_id)throw new Error(payload.message||('Daftar Cash HTTP '+gateway.status));
  db.prepare('UPDATE orders SET payment_id=?,payment_status=?,payment_test_mode=? WHERE id=?').run(String(payload.data.payment_id),String(payload.data.status||'pending'),payload.data.test_mode?1:0,ins.lastInsertRowid);
  db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(ins.lastInsertRowid,code,'payment_invoice_created',JSON.stringify({payment_id:payload.data.payment_id,test_mode:!!payload.data.test_mode,items:lines.length}));
  const createdOrder=db.prepare('SELECT * FROM orders WHERE id=?').get(ins.lastInsertRowid);await notifyNewOrder(createdOrder,lines);
  return res.json({ok:true,orderCode:code,checkoutUrl:payload.data.checkout_url,testMode:!!payload.data.test_mode});
 }catch(e){db.prepare("UPDATE orders SET payment_status='error' WHERE id=?").run(ins.lastInsertRowid);db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(ins.lastInsertRowid,code,'payment_invoice_error',String(e.message||'gateway error').slice(0,300));return res.status(502).json({error:'تعذر إنشاء فاتورة السلة من دفتر كاش. لم يتم تأكيد أي مبلغ. ('+String(e.message||'').slice(0,120)+')',orderCode:code});}
}

if(!name.trim()||!wa.trim())return res.status(400).json({error:'أكمل الاسم ورقم واتساب'});
let productName='',label='',price=0,currency='EGP',product=null;
if(b.productId&&b.amount){
 product=db.prepare('SELECT * FROM products WHERE id=? AND active=1').get(Number(b.productId));
 if(!product||product.name==='Xena Live'||!calculators[product.name])return res.status(404).json({error:'التطبيق غير موجود'});
 try{const q=calcFor(product.name,b.amount);productName=product.name;label=q.quantity.toLocaleString('en-US')+' '+q.unit+' — شحن '+q.amount.toFixed(2)+' EGP';price=q.amount;}catch(e){return res.status(400).json({error:e.message})}
}else if(b.packageId){
 const pack=db.prepare('SELECT pa.*,pr.name product_name,pr.id product_id,pr.requires_player_id,pr.requires_server_id,pr.player_label,pr.server_label FROM packages pa JOIN products pr ON pr.id=pa.product_id WHERE pa.id=? AND pr.active=1').get(Number(b.packageId));
 if(!pack)return res.status(404).json({error:'الباقة غير موجودة'});
 product=pack;productName=pack.product_name;label=pack.label;price=Number(pack.price);currency=String(pack.currency||'EGP').toUpperCase();
}else if(b.productId){
 product=db.prepare('SELECT * FROM products WHERE id=? AND active=1').get(Number(b.productId));
 if(!product)return res.status(404).json({error:'المنتج غير موجود'});
 productName=product.name;label='طلب تسعير يدوي — يتم تأكيد السعر والتوفر بعد مراجعة الطلب';price=0;currency='EGP';
}else return res.status(400).json({error:'اختر خدمة أو باقة صحيحة'});
if(product&&product.requires_player_id&&!String(b.playerId||'').trim())return res.status(400).json({error:product.player_label+' مطلوب'});
if(product&&product.requires_server_id&&!String(b.serverId||'').trim())return res.status(400).json({error:product.server_label+' مطلوب'});
if(name.trim().length<2||name.length>100||wa.trim().length<6||wa.length>40)return res.status(400).json({error:'راجع الاسم ورقم واتساب'});
if(String(b.notes||'').length>1000)return res.status(400).json({error:'الملاحظات أطول من المسموح'});
if(price>0&&currency!=='EGP')return res.status(400).json({error:'هذه الباقة ليست مسعّرة بالجنيه المصري، ولا يمكن إرسالها للدفع حاليًا.'});
const apiKey=String(process.env.DAFTAR_API_KEY||'').trim(),webhookSecret=String(process.env.DAFTAR_WEBHOOK_SECRET||'').trim();
if(price>0&&(!apiKey||!webhookSecret))return res.status(503).json({error:'بوابة الدفع لم تُفعّل بعد. يلزم ضبط مفاتيح Daftar Cash الآمنة على السيرفر.'});
const code='DT'+crypto.randomBytes(10).toString('hex').toUpperCase();
const email=db.prepare('SELECT email FROM customers WHERE id=?').get(req.session.customer.id).email;
const ins=db.prepare('INSERT INTO orders(order_code,product_name,package_label,price,currency,customer_name,email,whatsapp,player_id,server_id,notes,user_id,payment_status,payment_test_mode) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
 .run(code,productName,label,price,currency,name.trim(),email,wa.trim(),String(b.playerId||'').slice(0,120).trim(),String(b.serverId||'').slice(0,120).trim(),String(b.notes||'').trim(),req.session.customer.id,price>0?'creating':'not_required',apiKey.startsWith('vc_test_')?1:0);
db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(ins.lastInsertRowid,code,'created','طلب جديد');
if(price<=0){const order=db.prepare('SELECT * FROM orders WHERE id=?').get(ins.lastInsertRowid);await notifyNewOrder(order,[{productName,packageLabel:label,price:0,playerId:String(b.playerId||''),serverId:String(b.serverId||'')}]);return res.json({ok:true,orderCode:code,manualQuote:true});}
try{
 const gateway=await fetch('https://daftarcash.com/api/v1/payments/create/',{
  method:'POST',headers:{'Content-Type':'application/json','X-Merchant-Key':apiKey},
  body:JSON.stringify({amount:Number(price.toFixed(2)),merchant_order_id:code,redirect_url:(process.env.PUBLIC_URL||('https://'+req.get('host'))).replace(/\/$/,'')+'/account.html?payment=return&order='+encodeURIComponent(code),cancel_url:(process.env.PUBLIC_URL||('https://'+req.get('host'))).replace(/\/$/,'')+'/?page=categories',customer_phone:wa.trim(),customer_email:email,lang:'ar'}),
  signal:AbortSignal.timeout(15000)
 });
 const payload=await gateway.json().catch(()=>({}));
 if(!gateway.ok||!payload.success||!payload.data||!payload.data.checkout_url||!payload.data.payment_id)throw new Error(payload.message||('Daftar Cash HTTP '+gateway.status));
 db.prepare('UPDATE orders SET payment_id=?,payment_status=?,payment_test_mode=? WHERE id=?').run(String(payload.data.payment_id),String(payload.data.status||'pending'),payload.data.test_mode?1:0,ins.lastInsertRowid);
 db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(ins.lastInsertRowid,code,'payment_invoice_created',JSON.stringify({payment_id:payload.data.payment_id,test_mode:!!payload.data.test_mode}));
 const createdOrder=db.prepare('SELECT * FROM orders WHERE id=?').get(ins.lastInsertRowid);await notifyNewOrder(createdOrder,[{productName,packageLabel:label,price,playerId:String(b.playerId||''),serverId:String(b.serverId||'')}]);
 return res.json({ok:true,orderCode:code,checkoutUrl:payload.data.checkout_url,testMode:!!payload.data.test_mode});
}catch(e){
 db.prepare("UPDATE orders SET payment_status='error' WHERE id=?").run(ins.lastInsertRowid);
 db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(ins.lastInsertRowid,code,'payment_invoice_error',String(e.message||'gateway error').slice(0,300));
 return res.status(502).json({error:'تعذر إنشاء فاتورة الدفع من دفتر كاش. لم يتم تأكيد أي مبلغ. حاول مرة أخرى أو تواصل معنا. ('+String(e.message||'').slice(0,120)+')',orderCode:code});
}
});
app.post('/api/webhooks/daftar-cash',function(req,res){
 const secret=String(process.env.DAFTAR_WEBHOOK_SECRET||'');
 if(!secret||!Buffer.isBuffer(req.rawBody))return res.status(503).send('webhook not configured');
 const received=String(req.get('X-VodaCash-Signature')||'').trim().toLowerCase();
 const expected=crypto.createHmac('sha256',secret).update(req.rawBody).digest('hex');
 const a=Buffer.from(received,'utf8'),b=Buffer.from(expected,'utf8');
 if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return res.status(401).send('invalid signature');
 let event;try{event=JSON.parse(req.rawBody.toString('utf8'))}catch(e){return res.status(400).send('invalid json')}
 const stamp=Date.parse(String(event.timestamp||''));
 if(!Number.isFinite(stamp)||Math.abs(Date.now()-stamp)>5*60*1000)return res.status(400).send('stale webhook');
 const deliveryId=String(req.get('X-VodaCash-Delivery-Id')||'').trim();
 const eventName=String(event.event||''),paymentId=String(event.payment_id||''),orderCode=String(event.merchant_order_id||'').trim().toUpperCase();
 if(!deliveryId||!paymentId||!orderCode)return res.status(400).send('missing event identifiers');
 const order=db.prepare('SELECT * FROM orders WHERE order_code=?').get(orderCode);
 if(!order||String(order.payment_id||'')!==paymentId)return res.sendStatus(200);
 if(event.test_mode)return res.sendStatus(200);
 if(Number(event.amount)!==Number(order.price)||String(order.currency).toUpperCase()!=='EGP')return res.sendStatus(200);
 try{db.prepare('INSERT INTO daftar_webhook_deliveries(delivery_id,event,payment_id) VALUES(?,?,?)').run(deliveryId,eventName,paymentId)}catch(e){if(String(e.message).includes('UNIQUE'))return res.sendStatus(200);throw e}
 if(eventName==='payment.completed'){
  db.prepare("UPDATE orders SET payment_status='completed',payment_transaction_id=?,status=CASE WHEN status='Pending' THEN 'Processing' ELSE status END WHERE order_code=? AND payment_id=?").run(String(event.verified_transaction_id||''),orderCode,paymentId);
  db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(order.id,orderCode,'payment_completed',JSON.stringify({payment_id:paymentId,transaction_id:event.verified_transaction_id||''}));
 }else if(eventName==='payment.failed'||eventName==='payment.expired'){
  db.prepare('UPDATE orders SET payment_status=? WHERE order_code=? AND payment_id=?').run(eventName==='payment.failed'?'failed':'expired',orderCode,paymentId);
  db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(order.id,orderCode,eventName,paymentId);
 }else if(eventName==='payment.refunded'){
  db.prepare("UPDATE orders SET payment_status='refunded' WHERE order_code=? AND payment_id=?").run(orderCode,paymentId);
  db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(order.id,orderCode,eventName,paymentId);
 }
 return res.sendStatus(200);
});
app.get('/api/orders/:code',function(req,res){if(!limitPublic('track:'+req.ip,40,600000))return res.status(429).json({error:'محاولات تتبع كثيرة. حاول لاحقًا.'});const o=db.prepare('SELECT order_code,product_name,package_label,status,created_at FROM orders WHERE order_code=?').get(String(req.params.code).toUpperCase());if(!o)return res.status(404).json({error:'لم نعثر على طلب بهذا الرقم'});res.json(o)});
const loginAttempts=new Map();
app.post('/api/admin/login',function(req,res){const b=req.body||{},ip=req.ip||'unknown',now=Date.now(),entry=loginAttempts.get(ip)||{count:0,until:0};if(entry.until>now)return res.status(429).json({error:'محاولات كثيرة. حاول بعد قليل.'});const a=db.prepare('SELECT * FROM admins WHERE username=? AND active=1').get(String(b.username||'').trim());if(!a||!verifyPassword(String(b.password||''),a.password_hash||a.password)){entry.count++;if(entry.count>=7){entry.until=now+900000;entry.count=0}loginAttempts.set(ip,entry);return res.status(401).json({error:'اسم المستخدم أو كلمة المرور غير صحيحة'})}loginAttempts.delete(ip);req.session.regenerate(err=>{if(err)return res.status(500).json({error:'تعذر بدء الجلسة'});req.session.admin={id:a.id};req.session.save(e=>{if(e)return res.status(500).json({error:'تعذر حفظ الجلسة'});res.json({ok:true})})})});
app.post('/api/admin/logout',auth,function(req,res){req.session.destroy(function(){res.clearCookie('connect.sid');res.json({ok:true})})});
app.get('/api/admin/me',auth,function(req,res){res.json({id:req.admin.id,username:req.admin.username,role:req.admin.role,mustChange:!!req.admin.must_change})});
app.post('/api/admin/first-login-update',auth,function(req,res){const b=req.body||{},username=String(b.username||'').trim(),password=String(b.password||'');if(!/^[A-Za-z0-9_.-]{4,32}$/.test(username))return res.status(400).json({error:'اسم المستخدم الجديد من 4 إلى 32 حرفًا إنجليزيًا أو أرقامًا'});if(password.length<12||!/[A-Za-z]/.test(password)||!/[0-9]/.test(password))return res.status(400).json({error:'كلمة المرور يجب أن تكون 12 حرفًا على الأقل وتحتوي على حروف وأرقام'});try{db.prepare("UPDATE admins SET username=?,password_hash=?,password='[managed]',must_change=0 WHERE id=?").run(username,hashPassword(password),req.admin.id);audit(req,'first_login_credentials_changed',username);const id=req.admin.id;req.session.regenerate(err=>{if(err)return res.status(500).json({error:'تم التحديث، سجل الدخول مرة أخرى'});req.session.admin={id};req.session.save(()=>res.json({ok:true}))})}catch(e){res.status(409).json({error:'اسم المستخدم مستخدم بالفعل'})}});
app.post('/api/admin/change-password',auth,function(req,res){const b=req.body||{},pw=String(b.newPassword||'');if(pw.length<12||!/[A-Za-z]/.test(pw)||!/[0-9]/.test(pw))return res.status(400).json({error:'كلمة المرور يجب أن تكون 12 حرفًا على الأقل وتحتوي على حروف وأرقام'});const a=db.prepare('SELECT * FROM admins WHERE id=?').get(req.admin.id);if(!verifyPassword(String(b.currentPassword||''),a.password_hash||a.password))return res.status(400).json({error:'كلمة المرور الحالية غير صحيحة'});db.prepare("UPDATE admins SET password_hash=?,password='[managed]' WHERE id=?").run(hashPassword(pw),req.admin.id);audit(req,'change_password',req.admin.username);const adminId=req.admin.id;req.session.regenerate(err=>{if(err)return res.status(500).json({error:'تم تغيير كلمة المرور؛ سجل الدخول مجددًا'});req.session.admin={id:adminId};req.session.save(()=>res.json({ok:true}))})});
app.get('/api/admin/orders',auth,allow('owner','manager','staff'),function(req,res){const q=String(req.query.q||'').trim().slice(0,100),status=String(req.query.status||''),from=String(req.query.from||''),to=String(req.query.to||'');let sql='SELECT * FROM orders WHERE 1=1',args=[];if(q){sql+=' AND (order_code LIKE ? OR customer_name LIKE ? OR whatsapp LIKE ? OR product_name LIKE ?)';const v='%'+q+'%';args.push(v,v,v,v)}if(['Pending','Processing','Completed','Cancelled'].includes(status)){sql+=' AND status=?';args.push(status)}if(/^\d{4}-\d{2}-\d{2}$/.test(from)){sql+=' AND date(created_at)>=date(?)';args.push(from)}if(/^\d{4}-\d{2}-\d{2}$/.test(to)){sql+=' AND date(created_at)<=date(?)';args.push(to)}sql+=' ORDER BY id DESC LIMIT 1000';res.json(db.prepare(sql).all(...args))});
app.get('/api/admin/orders/:id',auth,allow('owner','manager','staff'),function(req,res){const o=db.prepare('SELECT * FROM orders WHERE id=?').get(Number(req.params.id));if(!o)return res.status(404).json({error:'الطلب غير موجود'});const events=db.prepare('SELECT event,details,created_at FROM order_events WHERE order_id=? ORDER BY id').all(o.id);res.json({order:o,events})});
app.patch('/api/admin/orders/:id/cost',auth,allow('owner','manager'),function(req,res){const id=Number(req.params.id),cost=Number(req.body&&req.body.cost);if(!Number.isSafeInteger(id)||id<1||!Number.isFinite(cost)||cost<0||cost>1000000000)return res.status(400).json({error:'أدخل تكلفة صحيحة غير سالبة'});const o=db.prepare('SELECT order_code,currency FROM orders WHERE id=?').get(id);if(!o)return res.status(404).json({error:'الطلب غير موجود'});db.prepare('UPDATE orders SET cost_amount=? WHERE id=?').run(Number(cost.toFixed(2)),id);audit(req,'update_order_cost',o.order_code+':'+cost+' '+o.currency);res.json({ok:true,cost:Number(cost.toFixed(2)),currency:o.currency})});
app.get('/api/admin/notifications',auth,allow('owner','manager','staff'),function(req,res){const after=Math.max(0,Number(req.query.after)||0);const rows=db.prepare('SELECT id,order_id,order_code,event,details,created_at FROM order_events WHERE id>? ORDER BY id LIMIT 100').all(after);res.json(rows)});
app.get('/api/admin/stats',auth,allow('owner','manager','staff'),function(req,res){const total=db.prepare('SELECT COUNT(*) n FROM orders').get().n,completed=db.prepare("SELECT COUNT(*) n FROM orders WHERE status='Completed'").get(),pending=db.prepare("SELECT COUNT(*) n FROM orders WHERE status IN ('Pending','Processing')").get().n,cancelled=db.prepare("SELECT COUNT(*) n FROM orders WHERE status='Cancelled'").get().n,revenueByCurrency=db.prepare("SELECT currency,SUM(price) total FROM orders WHERE status='Completed' GROUP BY currency ORDER BY currency").all(),costByCurrency=db.prepare("SELECT currency,SUM(cost_amount) total FROM orders WHERE status='Completed' GROUP BY currency ORDER BY currency").all(),netProfitByCurrency=db.prepare("SELECT currency,SUM(price-cost_amount) total FROM orders WHERE status='Completed' GROUP BY currency ORDER BY currency").all(),byStatus=db.prepare('SELECT status,COUNT(*) count FROM orders GROUP BY status').all(),daily=db.prepare("SELECT date(created_at) day,COUNT(*) count FROM orders WHERE created_at>=datetime('now','-30 days') GROUP BY date(created_at) ORDER BY day").all();res.json({total,completedCount:completed.n,revenueByCurrency,costByCurrency,netProfitByCurrency,pending,cancelled,byStatus,daily})});
app.get('/api/admin/orders.csv',auth,allow('owner','manager','staff'),function(req,res){const rows=db.prepare('SELECT order_code,created_at,customer_name,whatsapp,product_name,package_label,player_id,server_id,price,currency,status,notes FROM orders ORDER BY id DESC').all();const cols=Object.keys(rows[0]||{order_code:'',created_at:'',customer_name:'',whatsapp:'',product_name:'',package_label:'',player_id:'',server_id:'',price:'',currency:'',status:'',notes:''});const q=v=>{let x=String(v==null?'':v);if(/^[=+@\\-]/.test(x))x="'"+x;return '"'+x.replace(/"/g,'""')+'"'};res.setHeader('Content-Type','text/csv; charset=utf-8');res.setHeader('Content-Disposition','attachment; filename="dragon-topup-orders.csv"');res.send('\uFEFF'+[cols.join(','),...rows.map(o=>cols.map(k=>q(o[k])).join(','))].join('\r\n'))});
app.patch('/api/admin/orders/:id',auth,allow('owner','manager','staff'),async function(req,res){const ok=['Pending','Processing','Completed','Cancelled'];if(!ok.includes(req.body.status))return res.status(400).json({error:'حالة غير صحيحة'});const id=Number(req.params.id);const order=db.prepare('SELECT * FROM orders WHERE id=?').get(id);if(!order)return res.status(404).json({error:'الطلب غير موجود'});db.prepare('UPDATE orders SET status=? WHERE id=?').run(req.body.status,id);db.prepare('INSERT INTO order_events(order_id,order_code,event,details) VALUES(?,?,?,?)').run(id,order.order_code,'status_changed',req.body.status);audit(req,'update_order_status',order.order_code+':'+req.body.status);await notifyOrderStatus(order,req.body.status);res.json({ok:true})});
app.post('/api/admin/products',auth,allow('owner','manager'),function(req,res){const b=req.body||{},category=String(b.category||'').trim(),name=String(b.name||'').trim();if(!category||!name||category.length>80||name.length>100)return res.status(400).json({error:'أدخل القسم واسم المنتج بشكل صحيح'});const reqPlayer=typeof b.requires_player_id==='boolean'?b.requires_player_id:category!=='البطاقات الرقمية';const x=db.prepare('INSERT INTO products(category,name,description,requires_player_id,requires_server_id,player_label,server_label) VALUES(?,?,?,?,?,?,?)').run(category,name,String(b.description||'').slice(0,500),reqPlayer?1:0,b.requires_server_id?1:0,String(b.player_label||'Player ID / Account ID').slice(0,80),String(b.server_label||'Server / Region').slice(0,80));audit(req,'create_product',name);res.json({id:x.lastInsertRowid})});
app.put('/api/admin/products/:id',auth,allow('owner','manager'),function(req,res){const id=Number(req.params.id),b=req.body||{},old=db.prepare('SELECT * FROM products WHERE id=?').get(id);if(!old)return res.status(404).json({error:'المنتج غير موجود'});const category=String(b.category||old.category).trim(),name=String(b.name||old.name).trim();db.prepare('UPDATE products SET category=?,name=?,description=?,requires_player_id=?,requires_server_id=?,player_label=?,server_label=?,active=? WHERE id=?').run(category,name,String(b.description==null?old.description:b.description).slice(0,500),b.requires_player_id==null?old.requires_player_id:(b.requires_player_id?1:0),b.requires_server_id==null?old.requires_server_id:(b.requires_server_id?1:0),String(b.player_label||old.player_label).slice(0,80),String(b.server_label||old.server_label).slice(0,80),b.active==null?old.active:(b.active?1:0),id);audit(req,'update_product',name);res.json({ok:true})});
app.post('/api/admin/packages',auth,allow('owner','manager'),function(req,res){const b=req.body||{},productId=Number(b.productId),label=String(b.label||'').trim(),price=Number(b.price),currency=String(b.currency||'EGP').trim().toUpperCase();if(!db.prepare('SELECT id FROM products WHERE id=? AND active=1').get(productId)||!label||label.length>120||!Number.isFinite(price)||price<=0||currency!=='EGP')return res.status(400).json({error:'أدخل المنتج والباقة والسعر والعملة بشكل صحيح'});const x=db.prepare('INSERT INTO packages(product_id,label,price,currency) VALUES(?,?,?,?)').run(productId,label,price,currency);audit(req,'create_package',label);res.json({id:x.lastInsertRowid})});
app.put('/api/admin/packages/:id',auth,allow('owner','manager'),function(req,res){const id=Number(req.params.id),b=req.body||{},old=db.prepare('SELECT * FROM packages WHERE id=?').get(id);if(!old)return res.status(404).json({error:'الباقة غير موجودة'});const label=String(b.label==null?old.label:b.label).trim(),price=Number(b.price==null?old.price:b.price),currency=String(b.currency||old.currency).toUpperCase(),productId=Number(b.productId==null?old.product_id:b.productId);if(!db.prepare('SELECT id FROM products WHERE id=? AND active=1').get(productId)||!label||label.length>120||!Number.isFinite(price)||price<=0||currency!=='EGP')return res.status(400).json({error:'بيانات الباقة غير صحيحة'});db.prepare('UPDATE packages SET product_id=?,label=?,price=?,currency=? WHERE id=?').run(productId,label,price,currency,id);audit(req,'update_package',label);res.json({ok:true})});
app.delete('/api/admin/packages/:id',auth,allow('owner','manager'),function(req,res){const id=Number(req.params.id),p=db.prepare('SELECT label FROM packages WHERE id=?').get(id);if(!p)return res.status(404).json({error:'الباقة غير موجودة'});db.prepare('DELETE FROM packages WHERE id=?').run(id);audit(req,'delete_package',p.label);res.json({ok:true})});
app.get('/api/admin/products',auth,allow('owner','manager'),function(req,res){res.json(db.prepare('SELECT * FROM products ORDER BY category,name').all())});
app.get('/api/admin/packages',auth,allow('owner','manager'),function(req,res){res.json(db.prepare('SELECT pa.*,p.name product_name FROM packages pa JOIN products p ON p.id=pa.product_id ORDER BY p.category,p.name,pa.id').all())});
const BACKUP_DIR=path.join(path.dirname(DB_FILE),'dragon-topup-backups');fs.mkdirSync(BACKUP_DIR,{recursive:true});
app.get('/api/admin/backups',auth,allow('owner'),function(req,res){res.json(fs.readdirSync(BACKUP_DIR).filter(x=>/^dragon-topup-\d{8}-\d{6}\.sqlite$/.test(x)).sort().reverse())});
app.post('/api/admin/backup',auth,allow('owner'),async function(req,res){try{const stamp=new Date().toISOString().replace(/[-:TZ.]/g,'').slice(0,14),name='dragon-topup-'+stamp+'.sqlite',file=path.join(BACKUP_DIR,name);await db.backup(file);audit(req,'create_backup',name);res.json({ok:true,name})}catch(e){res.status(500).json({error:'تعذر إنشاء النسخة الاحتياطية'})}});
app.get('/api/admin/backup/:name',auth,allow('owner'),function(req,res){const name=path.basename(req.params.name);if(!/^dragon-topup-\d{8}-\d{6}\.sqlite$/.test(name))return res.status(400).json({error:'اسم نسخة غير صالح'});const file=path.join(BACKUP_DIR,name);if(!fs.existsSync(file))return res.status(404).json({error:'النسخة غير موجودة'});res.download(file,name)});
app.post('/api/admin/restore/:name',auth,allow('owner'),async function(req,res){const name=path.basename(req.params.name);if(!/^dragon-topup-\d{8}-\d{6}\.sqlite$/.test(name))return res.status(400).json({error:'اسم نسخة غير صالح'});const file=path.join(BACKUP_DIR,name);if(!fs.existsSync(file))return res.status(404).json({error:'النسخة غير موجودة'});try{const stamp=new Date().toISOString().replace(/[-:TZ.]/g,'').slice(0,14),safety=path.join(BACKUP_DIR,'dragon-topup-'+stamp+'.sqlite');await db.backup(safety);db.pragma('wal_checkpoint(TRUNCATE)');db.close();fs.copyFileSync(file,DB_FILE);['-wal','-shm'].forEach(x=>{try{fs.unlinkSync(DB_FILE+x)}catch(e){}});res.json({ok:true,restarting:true});setTimeout(function(){process.exit(0)},500)}catch(e){res.status(500).json({error:'فشلت الاستعادة؛ لم يتم تأكيد التغيير'})}});
app.get('/api/admin/calculators',auth,allow('owner','manager'),function(req,res){res.json(db.prepare("SELECT p.id,p.name,p.category,COALESCE(c.enabled,0) enabled,COALESCE(c.min_amount,50) min_amount,COALESCE(c.rate,0) rate,COALESCE(c.unit,'Coins') unit FROM products p LEFT JOIN calculator_configs c ON c.product_id=p.id WHERE p.category='البث والدردشة' OR p.name IN ('BIGO Live','Poppo Live','Likee Live','MICO Live','Tango Live','Chamet','YoHo','Yalla','WePlay','Hago','SUGO','SoulChill','StarMaker','Litmatch','Hakuna Live','TikTok Coins','Xena Live') ORDER BY p.category,p.name").all())});
app.put('/api/admin/calculators/:id',auth,allow('owner','manager'),function(req,res){const id=Number(req.params.id),b=req.body||{},min=Number(b.min_amount),rate=Number(b.rate),unit=String(b.unit||'').trim();const p=db.prepare('SELECT id FROM products WHERE id=? AND active=1').get(id);if(!p)return res.status(404).json({error:'المنتج غير موجود'});if(typeof b.enabled!=='boolean'||!Number.isFinite(min)||min<0||!Number.isFinite(rate)||rate<0||!unit||unit.length>32)return res.status(400).json({error:'راجع تفعيل الحاسبة والحد الأدنى ومعدل التحويل والوحدة'});if(b.enabled&&(min<=0||rate<=0))return res.status(400).json({error:'لا يمكن تفعيل الحاسبة قبل إدخال حد أدنى ومعدل تحويل صحيحين'});db.prepare('INSERT INTO calculator_configs(product_id,enabled,min_amount,rate,unit) VALUES(?,?,?,?,?) ON CONFLICT(product_id) DO UPDATE SET enabled=excluded.enabled,min_amount=excluded.min_amount,rate=excluded.rate,unit=excluded.unit').run(id,b.enabled?1:0,min,rate,unit);audit(req,'update_calculator',String(id));res.json({ok:true})});
app.delete('/api/admin/products/:id',auth,allow('owner','manager'),function(req,res){const id=Number(req.params.id),p=db.prepare('SELECT name FROM products WHERE id=?').get(id);if(!p)return res.status(404).json({error:'المنتج غير موجود'});db.prepare('DELETE FROM packages WHERE product_id=?').run(id);db.prepare('UPDATE products SET active=0 WHERE id=?').run(id);audit(req,'archive_product',p.name);res.json({ok:true})});
app.get('/api/admin/accounts',auth,allow('owner','manager'),function(req,res){const q=req.admin.role==='owner'?"SELECT id,username,role,active,must_change,created_at FROM admins ORDER BY id":"SELECT id,username,role,active,must_change,created_at FROM admins WHERE role='staff' ORDER BY id";res.json(db.prepare(q).all())});
function randomToken(n){return crypto.randomBytes(n).toString('base64url')}
async function sendStoreEmail(to,subject,html){
 const apiKey=String(process.env.RESEND_API_KEY||'').trim(),from=String(process.env.MAIL_FROM||'').trim();
 if(!apiKey||!from||!to)return false;
 try{const response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+apiKey,'Content-Type':'application/json'},body:JSON.stringify({from,to:Array.isArray(to)?to:[to],subject,html})});if(!response.ok){console.error('Store email failed:',response.status,(await response.text()).slice(0,250));return false}return true}catch(e){console.error('Store email error:',e.message);return false}
}
function emailSafe(value){return String(value==null?'':value).replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]))}
async function notifyNewOrder(order,items){
 const rows=items.map(x=>'<li>'+emailSafe(x.productName)+' — '+emailSafe(x.packageLabel)+' — '+emailSafe(x.price)+' EGP'+(x.playerId?'<br>Player ID: '+emailSafe(x.playerId):'')+(x.serverId?'<br>Server: '+emailSafe(x.serverId):'')+'</li>').join('');
 const base='<div dir="rtl" style="font-family:Arial,sans-serif;line-height:1.9;color:#222"><h2>DRAGON TOPUP</h2><p>رقم الطلب: <b>'+emailSafe(order.order_code)+'</b></p><p>العميل: '+emailSafe(order.customer_name)+'</p><p>البريد: '+emailSafe(order.email)+'</p><p>واتساب: '+emailSafe(order.whatsapp)+'</p><ul>'+rows+'</ul><p>الإجمالي: <b>'+emailSafe(order.price)+' EGP</b></p><p>الحالة: '+emailSafe(order.status)+'</p></div>';
 await sendStoreEmail('info@dragon-topup.online','طلب جديد '+order.order_code+' | DRAGON TOPUP',base);
 if(order.email)await sendStoreEmail(order.email,'تم استلام طلبك '+order.order_code+' | DRAGON TOPUP',base+'<p>سنرسل لك تحديثًا عند تغيير حالة الطلب.</p>');
}
async function notifyOrderStatus(order,status){if(!order.email)return;const html='<div dir="rtl" style="font-family:Arial,sans-serif;line-height:1.9;color:#222"><h2>تحديث طلبك من DRAGON TOPUP</h2><p>رقم الطلب: <b>'+emailSafe(order.order_code)+'</b></p><p>حالة الطلب الجديدة: <b>'+emailSafe(status)+'</b></p><p>شكرًا لثقتك بنا.</p></div>';await sendStoreEmail(order.email,'تحديث طلب DRAGON TOPUP '+order.order_code,html)}

app.post('/api/admin/accounts',auth,allow('owner','manager'),function(req,res){const b=req.body||{},role=String(b.role||'staff');if(req.admin.role==='manager'&&role!=='staff')return res.status(403).json({error:'المدير يستطيع إنشاء حسابات الموظفين فقط'});if(!['manager','staff'].includes(role))return res.status(400).json({error:'نوع الحساب غير صحيح'});const username='dragon_'+randomToken(5).slice(0,8),password=randomToken(18)+'A7';try{const x=db.prepare("INSERT INTO admins(username,password,password_hash,role,active,created_by,must_change) VALUES(?,'[managed]',?,?,1,?,1)").run(username,hashPassword(password),role,req.admin.id);audit(req,'create_admin',username+':'+role);res.json({ok:true,id:x.lastInsertRowid,username:username,password:password,role:role})}catch(e){res.status(500).json({error:'تعذر إنشاء الحساب'})}});
app.patch('/api/admin/accounts/:id',auth,allow('owner','manager'),function(req,res){const id=Number(req.params.id),b=req.body||{},target=db.prepare('SELECT * FROM admins WHERE id=?').get(id);if(!target)return res.status(404).json({error:'الحساب غير موجود'});if(req.admin.role==='manager'&&target.role!=='staff')return res.status(403).json({error:'المدير يستطيع إدارة حسابات الموظفين فقط'});if(id===req.admin.id&&b.active===false)return res.status(400).json({error:'لا يمكنك إيقاف حسابك الحالي'});if(target.role==='owner'&&b.active===false&&db.prepare("SELECT COUNT(*) n FROM admins WHERE role='owner' AND active=1").get().n<=1)return res.status(400).json({error:'يجب وجود مالك نشط واحد على الأقل'});if(typeof b.active==='boolean')db.prepare('UPDATE admins SET active=? WHERE id=?').run(b.active?1:0,id);if(b.resetCredentials===true){const username='dragon_'+randomToken(5).slice(0,8),password=randomToken(18)+'A7';db.prepare("UPDATE admins SET username=?,password_hash=?,password='[managed]',must_change=1 WHERE id=?").run(username,hashPassword(password),id);audit(req,'reset_admin_credentials',username);return res.json({ok:true,username,password})}audit(req,'update_admin',target.username);res.json({ok:true})});
app.get('/api/admin/audit',auth,allow('owner'),function(req,res){res.json(db.prepare('SELECT username,action,target,created_at FROM admin_audit ORDER BY id DESC LIMIT 200').all())});
app.get('/health',function(req,res){res.json({ok:true,app:'DRAGON TOPUP'})});
app.get('*',function(req,res){res.status(404).send('Not found')});
app.listen(PORT,function(){console.log('DRAGON TOPUP listening on '+PORT)});