const json = (data, status=200) => new Response(JSON.stringify(data), {
  status, headers: { "content-type":"application/json; charset=utf-8", "cache-control":"no-store" }
});
const fail = (message, status=400) => json({error:message}, status);
const enc = new TextEncoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = (s) => Uint8Array.from(atob(s), c=>c.charCodeAt(0));
async function passwordHash(password, saltText) {
  const salt = saltText ? unb64(saltText) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:210000,hash:"SHA-256"},key,256);
  return `${b64(salt)}:${b64(bits)}`;
}
async function verifyPassword(password, stored) {
  const [salt, expected] = (stored||"").split(":");
  if(!salt || !expected) return false;
  const actual = await passwordHash(password,salt);
  return actual.split(":")[1] === expected;
}
function cookie(req,name) {
  const raw=req.headers.get("Cookie")||"";
  const item=raw.split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));
  return item ? decodeURIComponent(item.slice(name.length+1)) : "";
}
async function currentUser(req, env) {
  const sid=cookie(req,"didino_session");
  if(!sid) return null;
  const row=await env.DB.prepare("SELECT users.id,users.username,users.role FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.id=? AND sessions.expires_at>? AND users.active=1").bind(sid,Math.floor(Date.now()/1000)).first();
  return row||null;
}
function isAdmin(user){return user && user.role==="admin";}
async function requireUser(req,env,admin=false){
  const u=await currentUser(req,env);
  if(!u) throw new Response(JSON.stringify({error:"ابتدا وارد پنل شوید."}),{status:401,headers:{"content-type":"application/json"}});
  if(admin && !isAdmin(u)) throw new Response(JSON.stringify({error:"دسترسی مدیر کل لازم است."}),{status:403,headers:{"content-type":"application/json"}});
  return u;
}
async function body(req){try{return await req.json()}catch{return {}}}
async function route(req,env) {
  const url=new URL(req.url), path=url.pathname.replace(/^\/api\/?/,"").replace(/\/$/,""), method=req.method;
  if(path==="products" && method==="GET"){
    const {results}=await env.DB.prepare("SELECT id,name,type,description AS desc,price,old_price AS old,image_url AS img,tag,stock FROM products WHERE active=1 ORDER BY id DESC").all();
    return json({products:results});
  }
  if(path==="orders" && method==="POST"){
    const b=await body(req);
    if(!Array.isArray(b.items)||!b.items.length) return fail("سبد خرید خالی است.");
    const normalized=[];
    let total=0;
    for(const item of b.items){
      const p=await env.DB.prepare("SELECT id,name,price,stock,active FROM products WHERE id=?").bind(Number(item.id)).first();
      const qty=Math.max(1,Math.min(99,Number(item.qty)||1));
      if(!p||!p.active) return fail("یکی از محصولات دیگر موجود نیست.");
      if(p.stock<qty) return fail(`موجودی ${p.name} کافی نیست.`);
      normalized.push({id:p.id,name:p.name,price:p.price,qty});
      total+=p.price*qty;
    }
    const result=await env.DB.prepare("INSERT INTO orders(customer_name,phone,address,items_json,total) VALUES(?,?,?,?,?)")
      .bind(String(b.customer_name||""),String(b.phone||""),String(b.address||""),JSON.stringify(normalized),total).run();
    for(const it of normalized) await env.DB.prepare("UPDATE products SET stock=stock-?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(it.qty,it.id).run();
    return json({ok:true,order_id:result.meta.last_row_id,total},201);
  }
  if(path==="setup" && method==="POST"){
    if(!env.BOOTSTRAP_KEY) return fail("کلید راه‌اندازی در Cloudflare تنظیم نشده است.",503);
    const b=await body(req);
    if(b.key!==env.BOOTSTRAP_KEY) return fail("کلید راه‌اندازی نادرست است.",403);
    const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first();
    if(count.n>0) return fail("مدیر اولیه قبلاً ساخته شده است.",409);
    const username=String(b.username||"admin").trim();
    const password=String(b.password||"");
    if(username.length<3||password.length<12) return fail("نام کاربری حداقل ۳ و رمز عبور حداقل ۱۲ کاراکتر باشد.");
    const hash=await passwordHash(password);
    await env.DB.prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?,'admin')").bind(username,hash).run();
    return json({ok:true,message:"مدیر اصلی ساخته شد."},201);
  }
  if(path==="login" && method==="POST"){
    const b=await body(req), username=String(b.username||"").trim();
    const u=await env.DB.prepare("SELECT id,username,password_hash,role FROM users WHERE username=? AND active=1").bind(username).first();
    if(!u||!(await verifyPassword(String(b.password||""),u.password_hash))) return fail("نام کاربری یا رمز عبور اشتباه است.",401);
    const sid=b64(crypto.getRandomValues(new Uint8Array(32))).replace(/[/+=]/g,"");
    const expires=Math.floor(Date.now()/1000)+60*60*24*7;
    await env.DB.prepare("INSERT INTO sessions(id,user_id,expires_at) VALUES(?,?,?)").bind(sid,u.id,expires).run();
    return new Response(JSON.stringify({ok:true,user:{username:u.username,role:u.role}}),{headers:{"content-type":"application/json","cache-control":"no-store","set-cookie":`didino_session=${encodeURIComponent(sid)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`}});
  }
  if(path==="logout" && method==="POST"){
    const sid=cookie(req,"didino_session"); if(sid) await env.DB.prepare("DELETE FROM sessions WHERE id=?").bind(sid).run();
    return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","set-cookie":"didino_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"}});
  }
  if(path==="me" && method==="GET"){
    const u=await currentUser(req,env); return u?json({user:u}):fail("وارد نشده‌اید.",401);
  }
  const user=await requireUser(req,env,false);
  if(path==="products" && method==="POST"){
    const b=await body(req);
    if(!b.name||Number(b.price)<0) return fail("نام و قیمت معتبر وارد کنید.");
    const r=await env.DB.prepare("INSERT INTO products(name,type,description,price,old_price,image_url,tag,stock) VALUES(?,?,?,?,?,?,?,?)")
      .bind(String(b.name),String(b.type||"طبی"),String(b.description||""),Number(b.price)||0,Number(b.old_price)||0,String(b.image_url||""),String(b.tag||""),Math.max(0,Number(b.stock)||0)).run();
    return json({ok:true,id:r.meta.last_row_id},201);
  }
  const productMatch=path.match(/^products\/(\d+)$/);
  if(productMatch && method==="PUT"){
    const b=await body(req);
    await env.DB.prepare("UPDATE products SET name=?,type=?,description=?,price=?,old_price=?,image_url=?,tag=?,stock=?,updated_at=CURRENT_TIMESTAMP WHERE id=?")
      .bind(String(b.name||""),String(b.type||"طبی"),String(b.description||""),Number(b.price)||0,Number(b.old_price)||0,String(b.image_url||""),String(b.tag||""),Math.max(0,Number(b.stock)||0),Number(productMatch[1])).run();
    return json({ok:true});
  }
  if(productMatch && method==="DELETE"){
    await env.DB.prepare("UPDATE products SET active=0,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(Number(productMatch[1])).run();
    return json({ok:true});
  }
  if(path==="orders" && method==="GET"){
    const {results}=await env.DB.prepare("SELECT * FROM orders ORDER BY id DESC LIMIT 500").all();
    return json({orders:results.map(o=>({...o,items:JSON.parse(o.items_json)}))});
  }
  const orderMatch=path.match(/^orders\/(\d+)$/);
  if(orderMatch && method==="PATCH"){
    const b=await body(req), allowed=["new","processing","sent","done","cancelled"];
    if(!allowed.includes(b.status)) return fail("وضعیت نامعتبر است.");
    await env.DB.prepare("UPDATE orders SET status=? WHERE id=?").bind(b.status,Number(orderMatch[1])).run();
    return json({ok:true});
  }
  if(path==="report.csv" && method==="GET"){
    const {results}=await env.DB.prepare("SELECT id,customer_name,phone,total,status,created_at,items_json FROM orders ORDER BY id DESC").all();
    const q=v=>`"${String(v??"").replace(/"/g,'""')}"`;
    const rows=[["شماره سفارش","نام مشتری","تلفن","مبلغ (تومان)","وضعیت","تاریخ ثبت","اقلام"],...results.map(o=>[o.id,o.customer_name,o.phone,o.total,o.status,o.created_at,JSON.parse(o.items_json).map(i=>`${i.name} × ${i.qty}`).join(" | ")])];
    return new Response("\uFEFF"+rows.map(r=>r.map(q).join(",")).join("\r\n"),{headers:{"content-type":"text/csv; charset=utf-8","content-disposition":"attachment; filename=didino-orders.csv","cache-control":"no-store"}});
  }
  if(path==="backup.json" && method==="GET"){
    await requireUser(req,env,true);
    const [products,orders,users]=await Promise.all([
      env.DB.prepare("SELECT * FROM products").all(),
      env.DB.prepare("SELECT * FROM orders").all(),
      env.DB.prepare("SELECT id,username,role,active,created_at FROM users").all()
    ]);
    return new Response(JSON.stringify({format:"didino-backup-v1",created_at:new Date().toISOString(),products:products.results,orders:orders.results,users:users.results},null,2),{headers:{"content-type":"application/json; charset=utf-8","content-disposition":"attachment; filename=didino-backup.json","cache-control":"no-store"}});
  }
  if(path==="users" && method==="GET"){
    await requireUser(req,env,true);
    const {results}=await env.DB.prepare("SELECT id,username,role,active,created_at FROM users ORDER BY id").all();
    return json({users:results});
  }
  if(path==="users" && method==="POST"){
    await requireUser(req,env,true);
    const b=await body(req), username=String(b.username||"").trim(), password=String(b.password||""), role=b.role==="admin"?"admin":"manager";
    if(username.length<3||password.length<12) return fail("نام کاربری حداقل ۳ و رمز عبور حداقل ۱۲ کاراکتر باشد.");
    try{await env.DB.prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)").bind(username,await passwordHash(password),role).run();}
    catch(e){return fail("این نام کاربری قبلاً ثبت شده است.",409)}
    return json({ok:true},201);
  }
  const userMatch=path.match(/^users\/(\d+)$/);
  if(userMatch && method==="PATCH"){
    await requireUser(req,env,true);
    const b=await body(req);
    if(Number(userMatch[1])===user.id && b.active===false) return fail("نمی‌توانید حساب خودتان را غیرفعال کنید.");
    await env.DB.prepare("UPDATE users SET active=? WHERE id=?").bind(b.active?1:0,Number(userMatch[1])).run();
    return json({ok:true});
  }
  return fail("مسیر پیدا نشد.",404);
}
export async function onRequest({request,env}) {
  try{return await route(request,env)}
  catch(e){if(e instanceof Response)return e;return fail("خطای داخلی سرور.",500)}
  }
