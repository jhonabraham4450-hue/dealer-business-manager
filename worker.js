const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", ...headers } });
const fail = (message, status = 400) => json({ error: message }, status);
const id = () => crypto.randomUUID();
const today = () => new Date().toISOString().slice(0, 10);
const money = n => Math.round((Number(n) + Number.EPSILON) * 100) / 100;
const cookie = (value, maxAge) => `dbm_session=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
async function digest(value) {
  const bytes = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(hash)].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function passwordHash(password, salt = crypto.randomUUID()) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: new TextEncoder().encode(salt), iterations: 100000, hash: "SHA-256" }, key, 256);
  return { hash: [...new Uint8Array(bits)].map(x => x.toString(16).padStart(2, "0")).join(""), salt };
}
async function readBody(request) {
  try { return await request.json(); } catch { return null; }
}
async function currentUser(request, env) {
  const token = (request.headers.get("cookie") || "").split(";").map(x => x.trim()).find(x => x.startsWith("dbm_session="))?.slice(12);
  if (!token) return null;
  const tokenHash = await digest(token);
  return await env.DB.prepare("SELECT u.id,u.name,u.email,u.role FROM auth_sessions s JOIN app_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.is_active=1").bind(tokenHash, new Date().toISOString()).first();
}
async function audit(env, user, action, type, entityId, after) {
  await env.DB.prepare("INSERT INTO audit_log(id,user_id,action,entity_type,entity_id,after_json) VALUES(?,?,?,?,?,?)")
    .bind(id(), user?.id || null, action, type, entityId || null, after ? JSON.stringify(after) : null).run();
}
async function isPeriodClosed(env, date) {
  const key=String(date||today()).slice(0,7), year=key.slice(0,4);
  return !!(await env.DB.prepare("SELECT period_key FROM period_closings WHERE period_key IN (?,?) LIMIT 1").bind(key,year).first());
}
async function stockFor(env, productId) {
  const row = await env.DB.prepare("SELECT COALESCE(SUM(quantity_in-quantity_out),0) qty, COALESCE(SUM((quantity_in-quantity_out)*unit_cost),0) value FROM stock_movements WHERE product_id=? AND condition='good'").bind(productId).first();
  return { qty: Number(row?.qty || 0), value: Number(row?.value || 0), avg: Number(row?.qty || 0) > 0 ? Number(row.value) / Number(row.qty) : 0 };
}
function line(entryId, code, name, debit, credit, partyId = null, productId = null) {
  return ["INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id,product_id) VALUES(?,?,?,?,?,?,?,?)",
    id(), entryId, code, name, money(debit), money(credit), partyId, productId];
}
async function authSetup(request, env) {
  const count = await env.DB.prepare("SELECT COUNT(*) n FROM app_users").first();
  if (Number(count.n) > 0) return fail("Owner account already exists. Please log in.", 409);
  const body = await readBody(request);
  if (!body || !body.name?.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email || "") || (body.password || "").length < 10)
    return fail("নাম, সঠিক ইমেইল এবং কমপক্ষে ১০ অক্ষরের পাসওয়ার্ড দিন।");
  const { hash, salt } = await passwordHash(body.password);
  const userId = id(), token = crypto.randomUUID(), expires = new Date(Date.now() + 7 * 86400000).toISOString();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO app_users(id,name,email,password_hash,role) VALUES(?,?,?,?,'owner')").bind(userId, body.name.trim(), body.email.toLowerCase(), salt + ":" + hash),
    env.DB.prepare("INSERT INTO auth_sessions(id,user_id,token_hash,expires_at) VALUES(?,?,?,?)").bind(id(), userId, await digest(token), expires)
  ]);
  return json({ ok: true, user: { id: userId, name: body.name.trim(), email: body.email.toLowerCase(), role: "owner" } }, 201, { "set-cookie": cookie(token, 604800) });
}
async function authLogin(request, env) {
  const body = await readBody(request);
  if (!body?.email || !body?.password) return fail("ইমেইল ও পাসওয়ার্ড দিন।");
  const user = await env.DB.prepare("SELECT * FROM app_users WHERE email=? AND is_active=1").bind(body.email.toLowerCase()).first();
  if (!user) return fail("ইমেইল বা পাসওয়ার্ড সঠিক নয়।", 401);
  const [salt, stored] = user.password_hash.split(":");
  const computed = await passwordHash(body.password, salt);
  if (computed.hash !== stored) return fail("ইমেইল বা পাসওয়ার্ড সঠিক নয়।", 401);
  const token = crypto.randomUUID(), expires = new Date(Date.now() + 7 * 86400000).toISOString();
  await env.DB.prepare("INSERT INTO auth_sessions(id,user_id,token_hash,expires_at) VALUES(?,?,?,?)").bind(id(), user.id, await digest(token), expires).run();
  return json({ ok: true, user: { id: user.id, name: user.name, email: user.email, role: user.role } }, 200, { "set-cookie": cookie(token, 604800) });
}
async function handleApi(request, env) {
  const url = new URL(request.url), path = url.pathname, method = request.method;
  if (path === "/api/health" && method === "GET") {
    const row = await env.DB.prepare("SELECT COUNT(*) n FROM products").first();
    return json({ ok: true, database: "connected", products: Number(row.n) });
  }
  if (path === "/api/auth/status" && method === "GET") {
    const count = await env.DB.prepare("SELECT COUNT(*) n FROM app_users").first();
    return json({ setup_required: Number(count.n) === 0 });
  }
  if (path === "/api/auth/setup" && method === "POST") return authSetup(request, env);
  if (path === "/api/auth/login" && method === "POST") return authLogin(request, env);
  if (path === "/api/auth/logout" && method === "POST") {
    const token = (request.headers.get("cookie") || "").split(";").map(x => x.trim()).find(x => x.startsWith("dbm_session="))?.slice(12);
    if (token) await env.DB.prepare("DELETE FROM auth_sessions WHERE token_hash=?").bind(await digest(token)).run();
    return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });
  }
  const user = await currentUser(request, env);
  if (path === "/api/me" && method === "GET") return user ? json({ user }) : fail("অনুগ্রহ করে লগইন করুন।", 401);
  if (!user) return fail("অনুগ্রহ করে লগইন করুন।", 401);
  // Viewer accounts are strictly read-only; enforce this centrally for every API write.
  if (user.role === "viewer" && ["POST", "PUT", "PATCH", "DELETE"].includes(method))
    return fail("Viewer অ্যাকাউন্টে শুধু তথ্য দেখা যাবে; পরিবর্তনের অনুমতি নেই।", 403);
  if (method === "GET" && path === "/api/dashboard") {
    const [sales, receivable, stock, expenses, purchaseDue, saleDue] = await Promise.all([
      env.DB.prepare("SELECT COALESCE(SUM(total),0) v FROM business_transactions WHERE kind='sale' AND status='posted' AND transaction_date=?").bind(today()).first(),
      env.DB.prepare("SELECT COALESCE(SUM(total-paid),0) v FROM business_transactions WHERE kind='sale' AND status='posted'").first(),
      env.DB.prepare("SELECT COALESCE(SUM((quantity_in-quantity_out)*unit_cost),0) v FROM stock_movements WHERE condition='good'").first(),
      env.DB.prepare("SELECT COALESCE(SUM(amount),0) v FROM expenses WHERE expense_date=?").bind(today()).first(),
      env.DB.prepare("SELECT COALESCE(SUM(CASE WHEN kind='purchase' THEN total-paid WHEN kind='purchase_return' THEN -(total-paid) ELSE 0 END),0) v FROM business_transactions WHERE kind IN ('purchase','purchase_return') AND status='posted'").first(),
      env.DB.prepare("SELECT COALESCE(SUM(total-paid),0) v FROM business_transactions WHERE kind='sale' AND status='posted'").first()
    ]);
    return json({ today_sales: Number(sales.v), receivable: Number(saleDue.v), stock_value: Number(stock.v), today_expenses: Number(expenses.v), supplier_payable: Number(purchaseDue.v) });
  }
  if (path === "/api/settings" && method === "GET") {
    const rows=(await env.DB.prepare("SELECT setting_key,setting_value FROM app_settings ORDER BY setting_key").all()).results;
    return json({settings:Object.fromEntries(rows.map(x=>[x.setting_key,x.setting_value]))});
  }
  if (path === "/api/settings" && method === "POST") {
    if(user.role!=="owner") return fail("শুধু Owner ব্যবসার সেটিংস পরিবর্তন করতে পারবেন।",403);
    const b=await readBody(request), allowed=["business_name","owner_name","phone","address","currency","fiscal_year_start"];
    if(!b || Object.keys(b).some(k=>!allowed.includes(k))) return fail("সেটিংসের তথ্য সঠিক নয়।");
    const stmts=Object.entries(b).map(([k,v])=>env.DB.prepare("INSERT INTO app_settings(setting_key,setting_value,updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=CURRENT_TIMESTAMP").bind(k,String(v??"").trim()));
    if(stmts.length) await env.DB.batch(stmts);
    await audit(env,user,"update","settings","business",b);
    return json({ok:true});
  }
  if (path === "/api/users" && method === "GET") {
    if(user.role!=="owner") return fail("শুধু Owner ইউজার তালিকা দেখতে পারবেন।",403);
    return json({items:(await env.DB.prepare("SELECT id,name,email,role,is_active,created_at FROM app_users ORDER BY created_at").all()).results});
  }
  if (path === "/api/users" && method === "POST") {
    if(user.role!=="owner") return fail("শুধু Owner নতুন ইউজার তৈরি করতে পারবেন।",403);
    const b=await readBody(request);
    if(!b?.name?.trim() || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(b.email||"") || (b.password||"").length<10 || !["manager","staff","viewer"].includes(b.role)) return fail("নাম, সঠিক ইমেইল, কমপক্ষে ১০ অক্ষরের পাসওয়ার্ড ও Role দিন।");
    const {hash,salt}=await passwordHash(b.password),uid=id();
    try { await env.DB.prepare("INSERT INTO app_users(id,name,email,password_hash,role) VALUES(?,?,?,?,?)").bind(uid,b.name.trim(),b.email.toLowerCase(),salt+":"+hash,b.role).run(); }
    catch { return fail("এই ইমেইল আগে থেকেই ব্যবহার করা হয়েছে।"); }
    await audit(env,user,"create","user",uid,{name:b.name,email:b.email,role:b.role});
    return json({id:uid},201);
  }
  if (path === "/api/parties" && method === "GET") {
    const type = url.searchParams.get("type");
    const q = type ? env.DB.prepare("SELECT * FROM parties WHERE is_active=1 AND party_type=? ORDER BY name").bind(type) : env.DB.prepare("SELECT * FROM parties WHERE is_active=1 ORDER BY name");
    return json({ items: (await q.all()).results });
  }
  if (path === "/api/parties" && method === "POST") {
    const b = await readBody(request);
    if (!b?.name?.trim() || !["supplier","dealer","customer","sr","capital_provider","other"].includes(b.party_type)) return fail("নাম ও সঠিক পার্টির ধরন দিন।");
    const pid = id();
    const opening=money(b.opening_balance||0), side=b.balance_side==="credit"?"credit":"debit";
    await env.DB.prepare("INSERT INTO parties(id,party_type,name,phone,address,opening_balance,balance_side,notes) VALUES(?,?,?,?,?,?,?,?)")
      .bind(pid,b.party_type,b.name.trim(),b.phone||null,b.address||null,opening,side,b.notes||null).run();
    if(opening>0) {
      const je=id(); let debit=["3900","Opening Balance Equity"], credit=["3900","Opening Balance Equity"];
      if(b.party_type==="supplier") { if(side==="credit") credit=["2100","Supplier Payable"]; else debit=["1300","Supplier Advance"]; }
      else if(["dealer","customer"].includes(b.party_type)) { if(side==="debit") debit=["1100","Accounts Receivable"]; else credit=["2300","Customer Advance"]; }
      else if(b.party_type==="capital_provider") { if(side==="credit") credit=["3000","Capital Provider Balance"]; else debit=["3000","Capital Provider Balance"]; }
      else if(b.party_type==="sr") { if(side==="credit") credit=["2200","S/R Commission Payable"]; else debit=["1400","Other Receivable"]; }
      else { if(side==="credit") credit=["2300","Other Payable"]; else debit=["1400","Other Receivable"]; }
      await env.DB.batch([
        env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,today(),"opening_party",pid,"Opening balance — "+b.name.trim()),
        env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,debit[0],debit[1],opening,0,pid),
        env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,credit[0],credit[1],0,opening,pid)
      ]);
    }
    await audit(env,user,"create","party",pid,b); return json({ id: pid },201);
  }
  if (path === "/api/party-ledger" && method === "GET") {
    const partyId=url.searchParams.get("id"); if(!partyId) return fail("পার্টি নির্বাচন করুন।");
    const party=await env.DB.prepare("SELECT * FROM parties WHERE id=?").bind(partyId).first();
    if(!party) return fail("পার্টি পাওয়া যায়নি।",404);
    const tx=(await env.DB.prepare("SELECT t.*,p.name party_name FROM business_transactions t LEFT JOIN parties p ON p.id=t.party_id WHERE t.party_id=? ORDER BY t.transaction_date,t.created_at").bind(partyId).all()).results;
    const capitalRows=(await env.DB.prepare("SELECT * FROM capital_movements WHERE provider_id=? ORDER BY movement_date").bind(partyId).all()).results;
    const commissionRows=(await env.DB.prepare("SELECT * FROM sr_commissions WHERE sr_party_id=? ORDER BY earned_date").bind(partyId).all()).results;
    return json({party,transactions:tx,capital:capitalRows,commissions:commissionRows});
  }
  if (path === "/api/products" && method === "GET") {
    return json({ items: (await env.DB.prepare("SELECT * FROM products WHERE is_active=1 ORDER BY name").all()).results });
  }
  if (path === "/api/products" && method === "POST") {
    const b=await readBody(request);
    if(!b?.name?.trim()) return fail("পণ্যের নাম দিন।");
    const pid=id();
    try {
      await env.DB.prepare("INSERT INTO products(id,sku,name,unit,purchase_price,sale_price,reorder_level,expiry_date) VALUES(?,?,?,?,?,?,?,?)")
        .bind(pid,b.sku||null,b.name.trim(),b.unit||"pcs",Number(b.purchase_price||0),Number(b.sale_price||0),Number(b.reorder_level||0),b.expiry_date||null).run();
      if(Number(b.opening_qty||0)>0) {
        const qty=Number(b.opening_qty), cost=money(qty*Number(b.purchase_price||0)), je=id();
        await env.DB.batch([
          env.DB.prepare("INSERT INTO stock_movements(id,product_id,movement_date,movement_type,quantity_in,unit_cost,condition,notes) VALUES(?,?,?,'opening',?,?,'good','Opening stock')").bind(id(),pid,today(),qty,Number(b.purchase_price||0)),
          env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,today(),"opening_stock",pid,"Opening stock — "+b.name.trim()),
          env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,product_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,"1200","Inventory",cost,0,pid),
          env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,product_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,"3900","Opening Balance Equity",0,cost,pid)
        ]);
      }
      await audit(env,user,"create","product",pid,b); return json({id:pid},201);
    } catch(e) { return fail("পণ্য সংরক্ষণ হয়নি। SKU আগে ব্যবহৃত হয়ে থাকতে পারে।"); }
  }
  if (path === "/api/account-statement" && method === "GET") { const accountId=url.searchParams.get("id"); if(!accountId) return fail("অ্যাকাউন্ট নির্বাচন করুন।"); const account=await env.DB.prepare("SELECT * FROM money_accounts WHERE id=? AND is_active=1").bind(accountId).first(); if(!account) return fail("অ্যাকাউন্ট পাওয়া যায়নি।",404); const rows=(await env.DB.prepare("SELECT * FROM money_transactions WHERE account_id=? ORDER BY transaction_date,created_at").bind(accountId).all()).results; return json({account,items:rows}); }
  if (path === "/api/accounts" && method === "GET") return json({items:(await env.DB.prepare("SELECT a.*,a.opening_balance+COALESCE(SUM(CASE WHEN m.direction IN ('in','transfer_in') THEN m.amount ELSE -m.amount END),0) balance FROM money_accounts a LEFT JOIN money_transactions m ON m.account_id=a.id WHERE a.is_active=1 GROUP BY a.id ORDER BY a.name").all()).results});
  if (path === "/api/accounts" && method === "POST") {
    const b=await readBody(request);
    if(!b?.name?.trim() || !["cash","bank","bkash","nagad","other"].includes(b.account_type)) return fail("অ্যাকাউন্টের নাম ও ধরন দিন।");
    const aid=id(), opening=money(b.opening_balance||0);
    if(opening<0) return fail("Opening Balance ঋণাত্মক হতে পারবে না।");
    await env.DB.prepare("INSERT INTO money_accounts(id,account_type,name,opening_balance) VALUES(?,?,?,?)").bind(aid,b.account_type,b.name.trim(),opening).run();
    if(opening>0) {
      const je=id();
      await env.DB.batch([
        env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,today(),"opening_account",aid,"Opening balance — "+b.name.trim()),
        env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES(?,?,?,?,?,?)").bind(id(),je,"1000","Cash/Bank",opening,0),
        env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES(?,?,?,?,?,?)").bind(id(),je,"3900","Opening Balance Equity",0,opening)
      ]);
    }
    await audit(env,user,"create","money_account",aid,b); return json({id:aid},201);
  }
  if (path === "/api/transaction-detail" && method === "GET") {
    const txid=url.searchParams.get("id"); if(!txid) return fail("লেনদেন নির্বাচন করুন।");
    const transaction=await env.DB.prepare("SELECT t.*,p.name party_name,p.phone party_phone,p.address party_address FROM business_transactions t LEFT JOIN parties p ON p.id=t.party_id WHERE t.id=?").bind(txid).first();
    if(!transaction) return fail("লেনদেন পাওয়া যায়নি।",404);
    const items=(await env.DB.prepare("SELECT ti.*,p.name product_name,p.sku,p.unit FROM transaction_items ti JOIN products p ON p.id=ti.product_id WHERE ti.transaction_id=? ORDER BY ti.rowid").bind(txid).all()).results;
    const payments=(await env.DB.prepare("SELECT mt.amount,ma.name account_name,ma.account_type FROM money_transactions mt JOIN money_accounts ma ON ma.id=mt.account_id WHERE mt.linked_transaction_id=? AND mt.category='purchase_payment' ORDER BY mt.created_at").bind(txid).all()).results;
    return json({transaction,items,payments});
  }
  if (path === "/api/due-transactions" && method === "GET") {
    const items=(await env.DB.prepare("SELECT t.*,p.name party_name FROM business_transactions t LEFT JOIN parties p ON p.id=t.party_id WHERE t.kind IN ('sale','purchase','sales_return') AND t.status='posted' AND t.total>t.paid ORDER BY t.transaction_date,t.created_at").all()).results;
    return json({items});
  }
  if (path === "/api/transactions" && method === "GET") {
    const kind=url.searchParams.get("kind");
    const q=kind?env.DB.prepare("SELECT t.*,p.name party_name FROM business_transactions t LEFT JOIN parties p ON p.id=t.party_id WHERE t.kind=? ORDER BY t.transaction_date DESC,t.created_at DESC LIMIT 300").bind(kind):env.DB.prepare("SELECT t.*,p.name party_name FROM business_transactions t LEFT JOIN parties p ON p.id=t.party_id ORDER BY t.transaction_date DESC,t.created_at DESC LIMIT 300");
    return json({items:(await q.all()).results});
  }
  if (path === "/api/transactions" && method === "POST") {
    const b=await readBody(request);
    if(!b || !["purchase","sale","purchase_return","sales_return"].includes(b.kind) || !Array.isArray(b.items) || !b.items.length || !b.party_id) return fail("লেনদেনের ধরন, পার্টি এবং পণ্য যোগ করুন।");
    const date=b.transaction_date||today(); if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409); const txid=id(), no="DBM-"+Date.now().toString(36).toUpperCase();
    let subtotal=0, cogs=0, returnCogs=0; const rows=[], stockRows=[], availableByProduct=new Map(), returnQtyByProduct=new Map();
    for(const item of b.items) {
      const product=await env.DB.prepare("SELECT * FROM products WHERE id=? AND is_active=1").bind(item.product_id).first();
      const qty=Number(item.quantity), price=Number(item.unit_price);
      if(!product || !(qty>0) || price<0) return fail("পণ্য, পরিমাণ বা মূল্য সঠিক নয়।");
      const st=await stockFor(env,product.id);
      const available=availableByProduct.has(product.id)?availableByProduct.get(product.id):st.qty;
      if(["sale","purchase_return"].includes(b.kind) && available<qty) return fail(product.name+" এর পর্যাপ্ত স্টক নেই। বর্তমান স্টক: "+available);
      if(["sale","purchase_return"].includes(b.kind)) availableByProduct.set(product.id,available-qty);
      let cost=["purchase","purchase_return"].includes(b.kind)?price:st.avg;
      if(b.kind==="sales_return") {
        const sold=await env.DB.prepare("SELECT COALESCE(SUM(CASE WHEN t.kind='sale' THEN ti.quantity WHEN t.kind='sales_return' THEN -ti.quantity ELSE 0 END),0) remaining FROM transaction_items ti JOIN business_transactions t ON t.id=ti.transaction_id WHERE t.party_id=? AND t.status='posted' AND t.kind IN ('sale','sales_return') AND ti.product_id=?").bind(b.party_id,product.id).first();
        const remaining=Number(sold?.remaining||0)-Number(returnQtyByProduct.get(product.id)||0);
        if(qty>remaining) return fail(product.name+" ফেরত দেওয়ার পরিমাণ এই কাস্টমারের বিক্রিত অবশিষ্ট পরিমাণের বেশি। ফেরতযোগ্য: "+Math.max(0,remaining));
        returnQtyByProduct.set(product.id,Number(returnQtyByProduct.get(product.id)||0)+qty);
        const prior=await env.DB.prepare("SELECT CASE WHEN SUM(ti.quantity)>0 THEN SUM(ti.unit_cost*ti.quantity)/SUM(ti.quantity) ELSE 0 END unit_cost FROM transaction_items ti JOIN business_transactions t ON t.id=ti.transaction_id WHERE t.kind='sale' AND t.status='posted' AND t.party_id=? AND ti.product_id=?").bind(b.party_id,product.id).first();
        cost=Number(prior?.unit_cost||0);
        returnCogs+=qty*cost;
      }
      const amount=money(qty*price); subtotal+=amount;
      if(b.kind==="sale") cogs+=qty*st.avg;
      rows.push({id:id(),product_id:product.id,quantity:qty,unit_price:price,unit_cost:cost,line_total:amount});
      const isIn=["purchase","sales_return"].includes(b.kind);
      stockRows.push({product_id:product.id,qty,price,cost,isIn,condition:String(b.resalable)==="false" && b.kind==="sales_return"?"damaged":"good"});
    }
    const discount=Number(b.discount||0); let purchasePayments=[]; if(b.kind==='purchase'){for(const p of (Array.isArray(b.payments)?b.payments:[])){const amount=money(p.amount);if(!(amount>0))continue;const account=await env.DB.prepare("SELECT id,account_type,name FROM money_accounts WHERE id=? AND is_active=1").bind(p.money_account_id||"").first();if(!account||!["cash","bank"].includes(account.account_type))return fail("ক্রয়ের পেমেন্টে বৈধ Cash বা Bank অ্যাকাউন্ট নির্বাচন করুন।");purchasePayments.push({account,amount});}} const paidInput=b.kind==='purchase'?money(purchasePayments.reduce((n,p)=>n+p.amount,0)):Number(b.paid||0);
    if(!Number.isFinite(discount) || discount<0 || discount>subtotal) return fail("ডিসকাউন্ট মোট পণ্যমূল্যের মধ্যে সঠিকভাবে দিন।");
    const total=money(subtotal-discount);
    if(!Number.isFinite(paidInput) || paidInput<0 || paidInput>total) return fail("পরিশোধের পরিমাণ মোট বিলের বেশি বা ঋণাত্মক হতে পারবে না।");
    const paid=money(paidInput);
    if(b.kind==="purchase" && subtotal>0 && discount>0) {
      const factor=total/subtotal;
      for(const r of rows) r.unit_cost=money(r.unit_cost*factor);
      for(const st of stockRows) st.cost=money(st.cost*factor);
    }
    let resolvedAccount=null, storedPaymentMethod=b.payment_method||"due";
    const entryId=id(), stmts=[
      env.DB.prepare("INSERT INTO business_transactions(id,transaction_no,kind,party_id,transaction_date,subtotal,discount,total,paid,payment_method,status,notes,created_by) VALUES(?,?,?,?,?,?,?,?,?,?, 'posted',?,?)")
        .bind(txid,no,b.kind,b.party_id,date,money(subtotal),discount,total,paid,storedPaymentMethod,b.notes||null,user.id)
    ];
    for(const r of rows) stmts.push(env.DB.prepare("INSERT INTO transaction_items(id,transaction_id,product_id,quantity,unit_price,unit_cost,line_total) VALUES(?,?,?,?,?,?,?)").bind(r.id,txid,r.product_id,r.quantity,r.unit_price,r.unit_cost,r.line_total));
    for(const s of stockRows) {
      const incoming=s.isIn;
      const qIn=incoming?s.qty:0, qOut=incoming?0:s.qty;
      stmts.push(env.DB.prepare("INSERT INTO stock_movements(id,product_id,movement_date,movement_type,quantity_in,quantity_out,unit_cost,condition,source_transaction_id,notes) VALUES(?,?,?,?,?,?,?,?,?,?)")
        .bind(id(),s.product_id,date,b.kind,qIn,qOut,s.cost,s.condition,txid,b.notes||null));
    }
    const dr=[],cr=[];
    if(b.kind==="purchase") { dr.push(["1200","Inventory",total]); if(total-paid) cr.push(["2100","Supplier Payable",money(total-paid)]); for(const p of purchasePayments) cr.push([p.account.account_type==="bank"?"1010":"1000",p.account.name,p.amount]); }
    if(b.kind==="sale") { if(paid) dr.push(["1000","Cash/Bank",paid]); if(total-paid) dr.push(["1100","Accounts Receivable",money(total-paid)]); cr.push(["4000","Sales Revenue",total]); if(cogs) { dr.push(["5000","Cost of Goods Sold",money(cogs)]); cr.push(["1200","Inventory",money(cogs)]); } }
    if(b.kind==="purchase_return") { if(total-paid) dr.push(["2100","Supplier Payable",money(total-paid)]); if(paid) dr.push(["1000","Cash/Bank",paid]); cr.push(["1200","Inventory",total]); }
    if(b.kind==="sales_return") { dr.push(["4100","Sales Returns",total]); if(paid) cr.push(["1000","Cash/Bank",paid]); if(total-paid) cr.push(["2300","Customer Refund Payable",money(total-paid)]); if(returnCogs) { dr.push([String(b.resalable)==="false"?"5200":"1200",String(b.resalable)==="false"?"Damage Loss":"Inventory",money(returnCogs)]); cr.push(["5000","Cost of Goods Sold",money(returnCogs)]); } }
    const sumD=money(dr.reduce((s,x)=>s+x[2],0)), sumC=money(cr.reduce((s,x)=>s+x[2],0));
    if(Math.abs(sumD-sumC)>0.01) return fail("লেনদেনের হিসাব ভারসাম্যপূর্ণ হয়নি; সংরক্ষণ বাতিল।",500);
    stmts.push(env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(entryId,date,b.kind,txid,no));
    for(const x of dr) stmts.push(env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),entryId,x[0],x[1],x[2],0,b.party_id));
    for(const x of cr) stmts.push(env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),entryId,x[0],x[1],0,x[2],b.party_id));
    if(b.kind==="purchase") {
      for(const p of purchasePayments) stmts.push(env.DB.prepare("INSERT INTO money_transactions(id,account_id,transaction_date,direction,amount,category,party_id,linked_transaction_id) VALUES(?,?,?,?,?,?,?,?)").bind(id(),p.account.id,date,"out",p.amount,"purchase_payment",b.party_id,txid));
      storedPaymentMethod=purchasePayments.length===0?"due":purchasePayments.length>1?"other":purchasePayments[0].account.account_type;
      stmts.push(env.DB.prepare("UPDATE business_transactions SET payment_method=? WHERE id=?").bind(storedPaymentMethod,txid));
    } else if(paid>0 && ["sale","purchase_return","sales_return"].includes(b.kind)) {
      if(b.money_account_id==="due" || (!b.money_account_id && b.payment_method==="due")) return fail("পরিশোধের পরিমাণ দিলে নির্দিষ্ট Cash/Bank অ্যাকাউন্ট নির্বাচন করুন।");
      if(b.money_account_id) resolvedAccount=await env.DB.prepare("SELECT id,account_type FROM money_accounts WHERE id=? AND is_active=1").bind(b.money_account_id).first();
      else { const accountType=b.payment_method==="bank"?"bank":b.payment_method==="bkash"?"bkash":b.payment_method==="nagad"?"nagad":"cash"; resolvedAccount=await env.DB.prepare("SELECT id,account_type FROM money_accounts WHERE account_type=? AND is_active=1 ORDER BY rowid LIMIT 1").bind(accountType).first(); }
      if(!resolvedAccount) return fail("নির্বাচিত Cash / Bank অ্যাকাউন্ট পাওয়া যায়নি বা বন্ধ আছে।");
      storedPaymentMethod=resolvedAccount.account_type;
      stmts.push(env.DB.prepare("UPDATE business_transactions SET payment_method=? WHERE id=?").bind(storedPaymentMethod,txid));
      stmts.push(env.DB.prepare("INSERT INTO money_transactions(id,account_id,transaction_date,direction,amount,category,party_id,linked_transaction_id) VALUES(?,?,?,?,?,?,?,?)").bind(id(),resolvedAccount.id,date,["purchase","sales_return"].includes(b.kind)?"out":"in",paid,b.kind==="purchase"?"purchase_payment":b.kind==="sale"?"sale_collection":b.kind==="purchase_return"?"supplier_refund":"customer_refund",b.party_id,txid));
    }
    await env.DB.batch(stmts);
    await audit(env,user,"post",b.kind,txid,{transaction_no:no,total,paid});
    return json({id:txid,transaction_no:no,total,paid},201);
  }
  if (path === "/api/settlements" && method === "POST") {
    const b=await readBody(request); const amount=money(b?.amount);
    if(!b?.transaction_id || !b?.money_account_id || !(amount>0)) return fail("লেনদেন, অ্যাকাউন্ট ও পরিমাণ দিন।");
    const tx=await env.DB.prepare("SELECT * FROM business_transactions WHERE id=? AND status='posted'").bind(b.transaction_id).first();
    const account=await env.DB.prepare("SELECT * FROM money_accounts WHERE id=? AND is_active=1").bind(b.money_account_id).first();
    if(!tx||!account) return fail("লেনদেন বা অ্যাকাউন্ট পাওয়া যায়নি।",404);
    const due=money(Number(tx.total)-Number(tx.paid));
    if(amount>due) return fail("বকেয়ার চেয়ে বেশি টাকা নেওয়া/দেওয়া যাবে না।");
    const isSale=tx.kind==="sale", isSalesReturn=tx.kind==="sales_return", je=id(), date=b.payment_date||today(); if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409); const newPaid=money(Number(tx.paid)+amount);
    const accountCode=account.account_type==="bank"?"1010":"1000";
    const debitCode=isSale?accountCode:isSalesReturn?"2300":"2100", debitName=isSale?account.name:isSalesReturn?"Customer Refund Payable":"Supplier Payable";
    const creditCode=isSale?"1100":accountCode, creditName=isSale?"Accounts Receivable":account.name;
    await env.DB.batch([
      env.DB.prepare("UPDATE business_transactions SET paid=? WHERE id=?").bind(newPaid,tx.id),
      env.DB.prepare("INSERT INTO money_transactions(id,account_id,transaction_date,direction,amount,category,party_id,linked_transaction_id,reference_no,notes) VALUES(?,?,?,?,?,?,?,?,?,?)").bind(id(),account.id,date,isSale?"in":"out",amount,isSale?"dealer_collection":isSalesReturn?"customer_refund":"supplier_payment",tx.party_id,tx.id,b.reference_no||null,b.notes||null),
      env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,date,"settlement",tx.id,isSale?"Dealer/customer collection":isSalesReturn?"Customer refund paid":"Supplier payment"),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,debitCode,debitName,amount,0,tx.party_id),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,creditCode,creditName,0,amount,tx.party_id)
    ]);
    await audit(env,user,"settlement",tx.kind,tx.id,{amount,newPaid}); return json({ok:true,paid:newPaid,due:money(due-amount)});
  }
  if (path === "/api/transfers" && method === "POST") {
    const b=await readBody(request); const amount=money(b?.amount);
    if(!b?.from_account_id || !b?.to_account_id || b.from_account_id===b.to_account_id || !(amount>0)) return fail("দুটি আলাদা অ্যাকাউন্ট ও সঠিক পরিমাণ দিন।");
    const [from,to]=await Promise.all([
      env.DB.prepare("SELECT * FROM money_accounts WHERE id=? AND is_active=1").bind(b.from_account_id).first(),
      env.DB.prepare("SELECT * FROM money_accounts WHERE id=? AND is_active=1").bind(b.to_account_id).first()
    ]);
    if(!from||!to) return fail("অ্যাকাউন্ট পাওয়া যায়নি।");
    const tid=id(),je=id(),date=b.transaction_date||today(); if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409);
    await env.DB.batch([
      env.DB.prepare("INSERT INTO money_transactions(id,account_id,transaction_date,direction,amount,category,reference_no,notes) VALUES(?,?,?,'transfer_out',?,'account_transfer',?,?)").bind(id(),from.id,date,amount,b.reference_no||null,b.notes||null),
      env.DB.prepare("INSERT INTO money_transactions(id,account_id,transaction_date,direction,amount,category,reference_no,notes) VALUES(?,?,?,'transfer_in',?,'account_transfer',?,?)").bind(id(),to.id,date,amount,b.reference_no||null,b.notes||null),
      env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,date,"account_transfer",tid,"Account transfer"),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES(?,?,?,?,?,?)").bind(id(),je,"1000",to.name,amount,0),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES(?,?,?,?,?,?)").bind(id(),je,"1000",from.name,0,amount)
    ]);
    await audit(env,user,"transfer","money_account",tid,b); return json({id:tid},201);
  }
  if (path === "/api/warranty" && method === "GET") return json({items:(await env.DB.prepare("SELECT w.*,p.name product_name,pa.name party_name FROM warranty_records w LEFT JOIN products p ON p.id=w.product_id LEFT JOIN parties pa ON pa.id=w.party_id ORDER BY end_date").all()).results});
  if (path === "/api/warranty" && method === "POST") {
    const b=await readBody(request); if(!b?.start_date || !b?.end_date || !b?.serial_no) return fail("Serial number এবং Warranty তারিখ দিন।");
    const wid=id();
    await env.DB.prepare("INSERT INTO warranty_records(id,product_id,party_id,serial_no,start_date,end_date,details) VALUES(?,?,?,?,?,?,?)").bind(wid,b.product_id||null,b.party_id||null,b.serial_no,b.start_date,b.end_date,b.details||null).run();
    await audit(env,user,"create","warranty",wid,b); return json({id:wid},201);
  }
  if (path === "/api/expenses" && method === "GET") return json({items:(await env.DB.prepare("SELECT e.*,m.name account_name FROM expenses e LEFT JOIN money_accounts m ON m.id=e.money_account_id ORDER BY expense_date DESC LIMIT 300").all()).results});
  if (path === "/api/expenses" && method === "POST") {
    const b=await readBody(request); if(!b?.category || !(Number(b.amount)>0) || !b.money_account_id) return fail("খরচের খাত, পরিমাণ ও Cash/Bank অ্যাকাউন্ট নির্বাচন করুন।");
    const eid=id(), date=b.expense_date||today(), amount=money(b.amount), je=id(); if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409);
    const stmts=[env.DB.prepare("INSERT INTO expenses(id,expense_date,category,description,amount,money_account_id,paid_to) VALUES(?,?,?,?,?,?,?)").bind(eid,date,b.category,b.description||null,amount,b.money_account_id||null,b.paid_to||null),
      env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,date,"expense",eid,b.category)];
    stmts.push(env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES(?,?,?, ?,?,0)").bind(id(),je,"6000",b.category,amount));
    stmts.push(env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES(?,?,?, ?,0,?)").bind(id(),je,"1000","Cash/Bank",amount));
    if(b.money_account_id) stmts.push(env.DB.prepare("INSERT INTO money_transactions(id,account_id,transaction_date,direction,amount,category,notes) VALUES(?,?,?,'out',?,?,?)").bind(id(),b.money_account_id,date,amount,b.category,b.description||null));
    await env.DB.batch(stmts); await audit(env,user,"create","expense",eid,b); return json({id:eid},201);
  }
  if (path === "/api/stock" && method === "GET") {
    const items=(await env.DB.prepare("SELECT p.id,p.name,p.sku,p.unit,p.reorder_level,COALESCE(SUM(CASE WHEN s.condition='good' THEN s.quantity_in-s.quantity_out ELSE 0 END),0) quantity,COALESCE(SUM(CASE WHEN s.condition='good' THEN (s.quantity_in-s.quantity_out)*s.unit_cost ELSE 0 END),0) value,COALESCE(SUM(CASE WHEN s.condition='good' THEN (s.quantity_in-s.quantity_out)*p.sale_price ELSE 0 END),0) sale_value,COALESCE(SUM(CASE WHEN s.condition='damaged' THEN s.quantity_in-s.quantity_out ELSE 0 END),0) damaged,COALESCE(SUM(CASE WHEN s.condition='expired' THEN s.quantity_in-s.quantity_out ELSE 0 END),0) expired FROM products p LEFT JOIN stock_movements s ON s.product_id=p.id WHERE p.is_active=1 GROUP BY p.id ORDER BY p.name").all()).results;
    return json({items});
  }
  if (path === "/api/stock/movements" && method === "GET") {
    const rows=(await env.DB.prepare("SELECT s.*,p.name product_name,p.sku FROM stock_movements s JOIN products p ON p.id=s.product_id ORDER BY s.movement_date DESC,s.created_at DESC LIMIT 500").all()).results;
    return json({items:rows});
  }
  if (path === "/api/stock/adjust" && method === "POST") {
    const b=await readBody(request), qty=Number(b?.quantity), costInput=Number(b?.unit_cost||0);
    if(!b?.product_id || !(qty>0) || !["in","out"].includes(b.adjustment_type) || !String(b.notes||"").trim()) return fail("পণ্য, সঠিক পরিমাণ, যোগ/বিয়োগের ধরন এবং কারণ দিন।");
    if(!Number.isFinite(qty) || !Number.isFinite(costInput) || costInput<0) return fail("পরিমাণ বা ক্রয়মূল্য সঠিক নয়।");
    const product=await env.DB.prepare("SELECT id,name,purchase_price FROM products WHERE id=? AND is_active=1").bind(b.product_id).first();
    if(!product) return fail("পণ্য পাওয়া যায়নি বা নিষ্ক্রিয়।",404);
    const date=b.movement_date||today(); if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409);
    const st=await stockFor(env,b.product_id);
    if(b.adjustment_type==="out" && st.qty<qty) return fail("বর্তমান ভালো স্টকের চেয়ে বেশি বিয়োগ করা যাবে না। বর্তমান স্টক: "+st.qty);
    const unitCost=b.adjustment_type==="in"?costInput:st.avg;
    if(b.adjustment_type==="in" && !(unitCost>0)) return fail("স্টক যোগের সময় প্রতি এককের ক্রয়মূল্য দিন।");
    const amount=money(qty*unitCost), sid=id(), je=id();
    const statements=[env.DB.prepare("INSERT INTO stock_movements(id,product_id,movement_date,movement_type,quantity_in,quantity_out,unit_cost,condition,notes) VALUES(?,?,?,?,?,?,?,?,?)").bind(sid,b.product_id,date,"adjustment",b.adjustment_type==="in"?qty:0,b.adjustment_type==="out"?qty:0,unitCost,"good",String(b.notes).trim()),env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,date,"stock_adjustment",sid,(b.adjustment_type==="in"?"Manual stock addition: ":"Manual stock reduction: ")+product.name),env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,product_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,b.adjustment_type==="in"?"1200":"5200",b.adjustment_type==="in"?"Inventory":"Stock Adjustment Loss",amount,0,b.product_id),env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,product_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,b.adjustment_type==="in"?"3900":"1200",b.adjustment_type==="in"?"Opening Balance Equity":"Inventory",0,amount,b.product_id)];
    await env.DB.batch(statements); await audit(env,user,"adjust", "stock",sid,{...b,unit_cost:unitCost,amount}); return json({id:sid,quantity:qty,unit_cost:unitCost,amount},201);
  }
  if (path === "/api/capital" && method === "GET") return json({items:(await env.DB.prepare("SELECT c.*,p.name provider_name FROM capital_movements c JOIN parties p ON p.id=c.provider_id ORDER BY movement_date DESC").all()).results});
  if (path === "/api/capital" && method === "POST") {
    const b=await readBody(request); if(!b?.provider_id || !b.money_account_id || !(Number(b.amount)>0) || !["capital_in","capital_return","profit_share"].includes(b.movement_type)) return fail("পুঁজির তথ্য সঠিকভাবে দিন।");
    const cid=id(), date=b.movement_date||today(), je=id(), amount=money(b.amount); if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409);
    const account=b.money_account_id ? await env.DB.prepare("SELECT id FROM money_accounts WHERE id=?").bind(b.money_account_id).first() : null;
    const debitCode=b.movement_type==="capital_return"?"3000":b.movement_type==="profit_share"?"3200":"1000";
    const debitName=b.movement_type==="capital_return"?"Capital Provider Balance":b.movement_type==="profit_share"?"Profit Distribution":"Cash/Bank";
    const creditCode=b.movement_type==="capital_in"?"3000":"1000";
    const creditName=b.movement_type==="capital_in"?"Capital Provider Balance":"Cash/Bank";
    const stmts=[
      env.DB.prepare("INSERT INTO capital_movements(id,provider_id,movement_date,movement_type,amount,money_account_id,agreement_note) VALUES(?,?,?,?,?,?,?)").bind(cid,b.provider_id,date,b.movement_type,amount,b.money_account_id||null,b.agreement_note||null),
      env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,date,"capital",cid,b.movement_type),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,debitCode,debitName,amount,0,b.provider_id),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,creditCode,creditName,0,amount,b.provider_id)
    ];
    if(account) stmts.push(env.DB.prepare("INSERT INTO money_transactions(id,account_id,transaction_date,direction,amount,category,party_id,notes) VALUES(?,?,?,?,?,?,?,?)").bind(id(),account.id,date,b.movement_type==="capital_in"?"in":"out",amount,b.movement_type,b.provider_id,b.agreement_note||null));
    await env.DB.batch(stmts); await audit(env,user,"create","capital_movement",cid,b); return json({id:cid},201);
  }
  if (path === "/api/commissions" && method === "GET") return json({items:(await env.DB.prepare("SELECT c.*,p.name sr_name FROM sr_commissions c JOIN parties p ON p.id=c.sr_party_id ORDER BY earned_date DESC").all()).results});
  if (path === "/api/commissions" && method === "POST") {
    const b=await readBody(request); if(!b?.sr_party_id || !(Number(b.sales_base)>=0) || !(Number(b.rate_percent)>=0)) return fail("S/R ও কমিশনের তথ্য দিন।");
    const cid=id(), earned=money(Number(b.sales_base)*Number(b.rate_percent)/100), je=id(), date=b.earned_date||today(); if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409);
    const stmts=[
      env.DB.prepare("INSERT INTO sr_commissions(id,sr_party_id,earned_date,sales_base,rate_percent,earned_amount,paid_amount,status,notes) VALUES(?,?,?,?,?,?,0,'earned',?)").bind(cid,b.sr_party_id,date,Number(b.sales_base),Number(b.rate_percent),earned,b.notes||null),
      env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,date,"sr_commission",cid,"S/R commission earned"),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,"6100","S/R Commission Expense",earned,0,b.sr_party_id),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,"2200","S/R Commission Payable",0,earned,b.sr_party_id)
    ];
    await env.DB.batch(stmts); await audit(env,user,"create","sr_commission",cid,{...b,earned_amount:earned});
    return json({id:cid,earned_amount:earned},201);
  }
  if (path === "/api/commissions/pay" && method === "POST") {
    const b=await readBody(request); if(!b?.commission_id || !(Number(b.amount)>0) || !b.money_account_id) return fail("কমিশন, পরিমাণ ও পেমেন্ট অ্যাকাউন্ট দিন।");
    const c=await env.DB.prepare("SELECT * FROM sr_commissions WHERE id=?").bind(b.commission_id).first();
    const a=await env.DB.prepare("SELECT * FROM money_accounts WHERE id=? AND is_active=1").bind(b.money_account_id).first();
    if(!c || !a) return fail("কমিশন বা অ্যাকাউন্ট পাওয়া যায়নি।",404);
    const amount=money(b.amount), due=money(Number(c.earned_amount)-Number(c.paid_amount));
    if(amount>due) return fail("বকেয়া কমিশনের চেয়ে বেশি পরিশোধ করা যাবে না।");
    const je=id(), date=b.payment_date||today(), newPaid=money(Number(c.paid_amount)+amount); if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409);
    await env.DB.batch([
      env.DB.prepare("UPDATE sr_commissions SET paid_amount=?,status=? WHERE id=?").bind(newPaid,newPaid>=Number(c.earned_amount)?"paid":"part_paid",c.id),
      env.DB.prepare("INSERT INTO money_transactions(id,account_id,transaction_date,direction,amount,category,party_id,notes) VALUES(?,?,?,'out',?,'sr_commission_payment',?,?)").bind(id(),a.id,date,amount,c.sr_party_id,b.notes||null),
      env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,date,"commission_payment",c.id,"S/R commission paid"),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,"2200","S/R Commission Payable",amount,0,c.sr_party_id),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES(?,?,?,?,?,?)").bind(id(),je,"1000","Cash/Bank",0,amount)
    ]);
    await audit(env,user,"pay","sr_commission",c.id,{amount,payment_date:date,money_account_id:a.id,paid_total:newPaid,due_after:money(due-amount)});
    return json({ok:true,paid_amount:newPaid,due:money(due-amount)});
  }
  if (path === "/api/reports" && method === "GET") {
    const from=url.searchParams.get("from"), to=url.searchParams.get("to");
    const dateClause=from&&to?" AND transaction_date BETWEEN ? AND ?":"";
    const binds=from&&to?[from,to]:[];
    const [rev,returns,cogs,expenses,commission,damage,otherIncome,stock,receivable,payable,commissionDue,capital,cashRows,accountBalances]=await Promise.all([
      env.DB.prepare("SELECT COALESCE(SUM(total),0) v FROM business_transactions WHERE kind='sale' AND status='posted'"+dateClause).bind(...binds).first(),
      env.DB.prepare("SELECT COALESCE(SUM(total),0) v FROM business_transactions WHERE kind='sales_return' AND status='posted'"+dateClause).bind(...binds).first(),
      env.DB.prepare("SELECT COALESCE(SUM(jl.debit-jl.credit),0) v FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id WHERE jl.account_code='5000'"+(from&&to?" AND je.entry_date BETWEEN ? AND ?":"")).bind(...binds).first(),
      env.DB.prepare("SELECT COALESCE(SUM(amount),0) v FROM expenses WHERE 1=1"+(from&&to?" AND expense_date BETWEEN ? AND ?":"")).bind(...binds).first(),
      env.DB.prepare("SELECT COALESCE(SUM(jl.debit-jl.credit),0) v FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id WHERE jl.account_code='6100'"+(from&&to?" AND je.entry_date BETWEEN ? AND ?":"")).bind(...binds).first(),
      env.DB.prepare("SELECT COALESCE(SUM(jl.debit-jl.credit),0) v FROM journal_lines jl JOIN journal_entries je ON je.id=jl.journal_entry_id WHERE jl.account_code='5200'"+(from&&to?" AND je.entry_date BETWEEN ? AND ?":"")).bind(...binds).first(),
      env.DB.prepare("SELECT COALESCE(SUM(amount),0) v FROM other_income"+(from&&to?" WHERE income_date BETWEEN ? AND ?":"")).bind(...binds).first(),
      env.DB.prepare("SELECT COALESCE(SUM((quantity_in-quantity_out)*unit_cost),0) v FROM stock_movements WHERE condition='good'").first(),
      env.DB.prepare("SELECT COALESCE(SUM(CASE WHEN kind='sale' THEN total-paid WHEN kind='sales_return' THEN -(total-paid) ELSE 0 END),0) v FROM business_transactions WHERE kind IN ('sale','sales_return') AND status='posted'").first(),
      env.DB.prepare("SELECT COALESCE(SUM(CASE WHEN kind='purchase' THEN total-paid WHEN kind='purchase_return' THEN -(total-paid) ELSE 0 END),0) v FROM business_transactions WHERE kind IN ('purchase','purchase_return') AND status='posted'").first(),
      env.DB.prepare("SELECT COALESCE(SUM(earned_amount-paid_amount),0) v FROM sr_commissions WHERE status IN ('earned','part_paid')").first(),
      env.DB.prepare("SELECT COALESCE(SUM(CASE movement_type WHEN 'capital_in' THEN amount WHEN 'capital_return' THEN -amount ELSE 0 END),0) v FROM capital_movements").first(),
      env.DB.prepare("SELECT a.account_type,a.opening_balance+COALESCE(SUM(CASE WHEN m.direction IN ('in','transfer_in') THEN m.amount ELSE -m.amount END),0) balance FROM money_accounts a LEFT JOIN money_transactions m ON m.account_id=a.id WHERE a.is_active=1 GROUP BY a.id").all(),
      env.DB.prepare("SELECT account_code,COALESCE(SUM(debit),0) debit,COALESCE(SUM(credit),0) credit FROM journal_lines GROUP BY account_code").all()
    ]);
    const revenue=money(Number(rev.v)-Number(returns.v)), cost=Number(cogs.v), operating=Number(expenses.v), comm=Number(commission.v), damageLoss=Number(damage.v), income=Number(otherIncome.v);
    const gross=money(revenue-cost), net=money(gross-operating-comm-damageLoss+income);
    const cash=money(cashRows.results.filter(a=>a.account_type==="cash").reduce((sum,a)=>sum+Number(a.balance||0),0));
    const bank=money(cashRows.results.filter(a=>a.account_type==="bank").reduce((sum,a)=>sum+Number(a.balance||0),0));
    const mobileMoney=money(cashRows.results.filter(a=>["bkash","nagad","other"].includes(a.account_type)).reduce((sum,a)=>sum+Number(a.balance||0),0));
    const cashBankTotal=money(cash+bank+mobileMoney);
    const ledger=Object.fromEntries(accountBalances.results.map(x=>[x.account_code,{debit:Number(x.debit||0),credit:Number(x.credit||0)}]));
    const debitBalance=code=>Math.max(0,(ledger[code]?.debit||0)-(ledger[code]?.credit||0));
    const creditBalance=code=>Math.max(0,(ledger[code]?.credit||0)-(ledger[code]?.debit||0));
    const ar=debitBalance("1100"), supplierAdvance=debitBalance("1300"), otherReceivable=debitBalance("1400"), capitalAdvance=debitBalance("3000");
    const supplierPayable=creditBalance("2100"), commissionDueLedger=creditBalance("2200"), customerAdvance=creditBalance("2300"), capitalLiability=creditBalance("3000");
    const assets=money(cashBankTotal+ar+supplierAdvance+otherReceivable+capitalAdvance+Number(stock.v));
    const liabilities=money(supplierPayable+commissionDueLedger+customerAdvance+capitalLiability);
    return json({revenue:Number(rev.v),sales_returns:Number(returns.v),net_sales:revenue,cost_of_goods_sold:cost,gross_profit:gross,expenses:operating,commission_expense:comm,damage_loss:damageLoss,other_income:income,net_profit:net,stock_value:Number(stock.v),receivables:ar,supplier_advances:supplierAdvance,other_receivables:otherReceivable,supplier_payables:supplierPayable,customer_advances:customerAdvance,commission_payable:commissionDueLedger,capital_balance:money(capitalLiability-capitalAdvance),capital_provider_due:capitalLiability,capital_provider_advance:capitalAdvance,cash_balance:cash,bank_balance:bank,mobile_money_balance:mobileMoney,cash_bank_balance:cashBankTotal,total_assets:assets,total_liabilities:liabilities,equity:money(assets-liabilities)});
  }
  if (path === "/api/expiry" && method === "GET") {
    const items=(await env.DB.prepare("SELECT p.id,p.name,p.sku,p.expiry_date,COALESCE(SUM(CASE WHEN s.condition='good' THEN s.quantity_in-s.quantity_out ELSE 0 END),0) quantity FROM products p LEFT JOIN stock_movements s ON s.product_id=p.id WHERE p.is_active=1 AND p.expiry_date IS NOT NULL GROUP BY p.id ORDER BY p.expiry_date").all()).results;
    return json({items});
  }
  if (path === "/api/stock/damage" && method === "POST") {
    const b=await readBody(request); if(!b?.product_id || !(Number(b.quantity)>0) || !["damage","expiry"].includes(b.movement_type)) return fail("পণ্য, পরিমাণ এবং Damage/Expiry ধরন দিন।");
    const st=await stockFor(env,b.product_id); const qty=Number(b.quantity);
    if(st.qty<qty) return fail("পর্যাপ্ত ভালো স্টক নেই।");
    const product=await env.DB.prepare("SELECT name FROM products WHERE id=?").bind(b.product_id).first();
    const amount=money(qty*st.avg), sid=id(), je=id(), date=b.movement_date||today(), title=b.movement_type==="damage"?"Damage Loss":"Expiry Loss"; if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409);
    await env.DB.batch([
      env.DB.prepare("INSERT INTO stock_movements(id,product_id,movement_date,movement_type,quantity_out,unit_cost,condition,notes) VALUES(?,?,?,?,?,?,?,?)").bind(sid,b.product_id,date,b.movement_type,qty,st.avg,"good",b.notes||null),
      env.DB.prepare("INSERT INTO stock_movements(id,product_id,movement_date,movement_type,quantity_in,unit_cost,condition,notes) VALUES(?,?,?,?,?,?,?,?)").bind(id(),b.product_id,date,b.movement_type,qty,st.avg,b.movement_type==="expiry"?"expired":"damaged",b.notes||null),
      env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,date,b.movement_type,sid,(product?.name||"Product")+" "+title),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,product_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,"5200",title,amount,0,b.product_id),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,product_id) VALUES(?,?,?,?,?,?,?)").bind(id(),je,"1200","Inventory",0,amount,b.product_id)
    ]);
    await audit(env,user,"create",b.movement_type,sid,b); return json({id:sid,loss:amount},201);
  }
  if (path === "/api/income" && method === "GET") return json({items:(await env.DB.prepare("SELECT i.*,m.name account_name FROM other_income i LEFT JOIN money_accounts m ON m.id=i.money_account_id ORDER BY income_date DESC").all()).results});
  if (path === "/api/income" && method === "POST") {
    const b=await readBody(request); if(!b?.category || !(Number(b.amount)>0) || !b.money_account_id) return fail("আয়ের খাত, পরিমাণ ও অ্যাকাউন্ট দিন।");
    const iid=id(), je=id(), amount=money(b.amount), date=b.income_date||today(); if(await isPeriodClosed(env,date)) return fail("এই তারিখের হিসাবের সময়কাল বন্ধ।",409);
    await env.DB.batch([
      env.DB.prepare("INSERT INTO other_income(id,income_date,category,description,amount,money_account_id) VALUES(?,?,?,?,?,?)").bind(iid,date,b.category,b.description||null,amount,b.money_account_id),
      env.DB.prepare("INSERT INTO money_transactions(id,account_id,transaction_date,direction,amount,category,notes) VALUES(?,?,?,'in',?,?,?)").bind(id(),b.money_account_id,date,amount,b.category,b.description||null),
      env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(je,date,"other_income",iid,b.category),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES(?,?,?,?,?,?)").bind(id(),je,"1000","Cash/Bank",amount,0),
      env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES(?,?,?,?,?,?)").bind(id(),je,"4200","Other Income",0,amount)
    ]);
    await audit(env,user,"create","other_income",iid,b); return json({id:iid},201);
  }
  if (path === "/api/period-closings" && method === "GET") return json({items:(await env.DB.prepare("SELECT c.*,u.name closed_by_name FROM period_closings c LEFT JOIN app_users u ON u.id=c.closed_by ORDER BY c.period_key DESC").all()).results});
  if (path === "/api/period-closings" && method === "POST") {
    if(user.role!=="owner") return fail("শুধু Owner হিসাবের সময়কাল বন্ধ করতে পারবেন।",403);
    const b=await readBody(request), type=b?.period_type, key=String(b?.period_key||"");
    const valid=type==="month"?/^\d{4}-(0[1-9]|1[0-2])$/.test(key):type==="year"?/^\d{4}$/.test(key):false;
    if(!valid) return fail("মাস YYYY-MM অথবা বছর YYYY ফরম্যাটে দিন।");
    if(key>=today().slice(0,type==="month"?7:4)) return fail("চলতি বা ভবিষ্যৎ সময়কাল বন্ধ করা যাবে না।");
    try { const cid=id(); await env.DB.prepare("INSERT INTO period_closings(id,period_type,period_key,closed_by,notes) VALUES(?,?,?,?,?)").bind(cid,type,key,user.id,b.notes||null).run(); await audit(env,user,"close","accounting_period",cid,{period_type:type,period_key:key,notes:b.notes||null}); return json({id:cid,period_key:key},201); }
    catch { return fail("এই সময়কাল আগে থেকেই বন্ধ আছে।",409); }
  }
  if (path === "/api/recycle-bin" && method === "GET") {
    if(user.role!=="owner") return fail("শুধু Owner Recycle Bin দেখতে পারবেন।",403);
    return json({items:(await env.DB.prepare("SELECT id,entity_type,entity_id,record_json,deleted_at FROM deleted_records WHERE restored_at IS NULL ORDER BY deleted_at DESC").all()).results});
  }
  if (path === "/api/recycle-bin/archive" && method === "POST") {
    if(user.role!=="owner") return fail("শুধু Owner Archive করতে পারবেন।",403);
    const b=await readBody(request), map={product:["products","is_active"],party:["parties","is_active"],account:["money_accounts","is_active"],warranty:["warranty_records","status"]}, spec=map[b?.entity_type];
    if(!spec||!b?.entity_id) return fail("রেকর্ডের ধরন ও ID সঠিক নয়।");
    const [table,col]=spec, row=await env.DB.prepare("SELECT * FROM "+table+" WHERE id=?").bind(b.entity_id).first();
    if(!row) return fail("রেকর্ড পাওয়া যায়নি।",404);
    if(col==="is_active" && Number(row.is_active)!==1) return fail("রেকর্ডটি নিষ্ক্রিয়।",409);
    if(col==="status" && row.status==="closed") return fail("রেকর্ডটি বন্ধ।",409);
    const did=id();
    await env.DB.batch([env.DB.prepare("INSERT INTO deleted_records(id,entity_type,entity_id,record_json,deleted_by) VALUES(?,?,?,?,?)").bind(did,b.entity_type,b.entity_id,JSON.stringify(row),user.id),env.DB.prepare("UPDATE "+table+" SET "+col+"=? WHERE id=?").bind(col==="is_active"?0:"closed",b.entity_id)]);
    await audit(env,user,"archive",b.entity_type,b.entity_id,{deleted_record_id:did}); return json({id:did},201);
  }
  if (path === "/api/recycle-bin/restore" && method === "POST") {
    if(user.role!=="owner") return fail("শুধু Owner Restore করতে পারবেন।",403);
    const b=await readBody(request), d=await env.DB.prepare("SELECT * FROM deleted_records WHERE id=? AND restored_at IS NULL").bind(b?.id||"").first();
    if(!d) return fail("রেকর্ড পাওয়া যায়নি বা আগে Restore হয়েছে।",404);
    const map={product:["products","is_active"],party:["parties","is_active"],account:["money_accounts","is_active"],warranty:["warranty_records","status"]}, spec=map[d.entity_type];
    if(!spec) return fail("এই রেকর্ড Restore করা যাবে না।",409);
    const [table,col]=spec, snap=JSON.parse(d.record_json), exists=await env.DB.prepare("SELECT id FROM "+table+" WHERE id=?").bind(d.entity_id).first();
    if(!exists) return fail("মূল রেকর্ড পাওয়া যাচ্ছে না।",409);
    await env.DB.batch([env.DB.prepare("UPDATE "+table+" SET "+col+"=? WHERE id=?").bind(col==="is_active"?1:(snap.status||"active"),d.entity_id),env.DB.prepare("UPDATE deleted_records SET restored_at=CURRENT_TIMESTAMP WHERE id=?").bind(d.id)]);
    await audit(env,user,"restore",d.entity_type,d.entity_id,{deleted_record_id:d.id}); return json({ok:true});
  }
  if (path === "/api/backup/restore" && method === "POST") {
    if(user.role!=="owner") return fail("শুধু Owner Backup Restore করতে পারবেন।",403);
    if(Number(request.headers.get("content-length")||0)>5*1024*1024) return fail("Backup ফাইল ৫ MB-এর মধ্যে হতে হবে।",413);
    const payload=await readBody(request), tables=payload?.tables;
    if(payload?.database!=="dealer-business-manager-db"||!tables||typeof tables!=="object"||Array.isArray(tables)) return fail("Dealer Business Manager-এর সঠিক JSON Backup দিন।");
    const names=["parties","products","money_accounts","business_transactions","transaction_items","stock_movements","money_transactions","capital_movements","sr_commissions","expenses","journal_entries","journal_lines","other_income","warranty_records","app_settings","audit_log","deleted_records","period_closings","notifications"];
    let total=0;
    for(const name of names){const rows=tables[name]===undefined?[]:tables[name];if(!Array.isArray(rows))return fail("Backup table format সঠিক নয়: "+name);total+=rows.length;if(total>1000)return fail("একবারে সর্বোচ্চ ১০০০টি রেকর্ড Restore করা যাবে।",413);}
    for(const name of names){const c=await env.DB.prepare("SELECT COUNT(*) n FROM "+name).first();if(Number(c?.n||0)>0)return fail("এই ডাটাবেজে আগে থেকেই ব্যবসার ডাটা আছে। নিরাপত্তার জন্য Restore বন্ধ রাখা হয়েছে; খালি ডাটাবেজ ব্যবহার করুন।",409);}
    const statements=[];
    for(const name of names){
      const rows=tables[name]||[];if(!rows.length)continue;
      const info=(await env.DB.prepare("PRAGMA table_info("+name+")").all()).results,allowed=new Set(info.map(x=>x.name));
      for(const raw of rows){
        if(!raw||typeof raw!=="object"||Array.isArray(raw))return fail("Backup row format সঠিক নয়।");
        const row={};for(const [k,v] of Object.entries(raw))if(allowed.has(k))row[k]=v;
        for(const k of ["created_by","user_id","deleted_by","closed_by"])if(k in row&&row[k]!==null)row[k]=user.id;
        const cols=Object.keys(row);if(!cols.length)return fail("Backup column পাওয়া যায়নি: "+name);
        statements.push(env.DB.prepare("INSERT INTO "+name+"("+cols.join(",")+") VALUES("+cols.map(()=>"?").join(",")+")").bind(...cols.map(k=>row[k])));
      }
    }
    try{if(statements.length)await env.DB.batch(statements);}catch{return fail("Restore হয়নি। Backup version ও database migration মিলিয়ে দেখুন।",409);}
    await audit(env,user,"restore","database_backup",null,{record_count:total,source:payload.database||"unknown"});
    return json({ok:true,restored_records:total});
  }
  if (path === "/api/backup/export" && method === "GET") {
    const names=["parties","products","business_transactions","transaction_items","stock_movements","money_accounts","money_transactions","capital_movements","sr_commissions","expenses","journal_entries","journal_lines","other_income","warranty_records","app_settings","audit_log","deleted_records","period_closings","notifications"];
    const data={exported_at:new Date().toISOString(),database:"dealer-business-manager-db",tables:{}};
    for(const name of names) data.tables[name]=(await env.DB.prepare("SELECT * FROM "+name).all()).results;
    return json(data,200,{"content-disposition":"attachment; filename=dealer-business-manager-backup.json"});
  }
  if (path === "/api/transactions/reverse" && method === "POST") {
    if(user.role!=="owner") return fail("শুধু Owner চালান বাতিল করতে পারবেন।",403);
    const b=await readBody(request), tx=await env.DB.prepare("SELECT * FROM business_transactions WHERE id=? AND status='posted'").bind(b?.id||"").first();
    if(!tx) return fail("চালান পাওয়া যায়নি বা আগে বাতিল হয়েছে।",404);
    if(!["purchase","sale"].includes(tx.kind)) return fail("এই স্ক্রিন থেকে শুধু ক্রয় বা বিক্রয় চালান বাতিল করা যাবে।",409);
    if(Number(tx.paid)!==0) return fail("এই চালানে পেমেন্ট আছে। আগে পেমেন্ট/রিফান্ড সমন্বয় প্রয়োজন; নিরাপত্তার জন্য বাতিল করা হয়নি।",409);
    const date=today();
    if(await isPeriodClosed(env,date)) return fail("আজকের হিসাবের সময়কাল বন্ধ; Reversal করা যাবে না।",409);
    const items=(await env.DB.prepare("SELECT * FROM transaction_items WHERE transaction_id=?").bind(tx.id).all()).results;
    if(!items.length) return fail("চালানের পণ্যের তথ্য পাওয়া যায়নি।",409);
    const priorReturns=await env.DB.prepare("SELECT COUNT(*) n FROM business_transactions r JOIN transaction_items ri ON ri.transaction_id=r.id WHERE r.party_id=? AND r.kind IN ('sales_return','purchase_return') AND r.status='posted' AND r.transaction_date>=? AND ri.product_id IN (SELECT product_id FROM transaction_items WHERE transaction_id=?)").bind(tx.party_id,tx.transaction_date,tx.id).first();
    if(Number(priorReturns?.n||0)>0) return fail("এই পার্টি/পণ্যে রিটার্ন রেকর্ড আছে। আগে হিসাব মিলিয়ে আলাদা সমন্বয় প্রয়োজন।",409);
    const movements=(await env.DB.prepare("SELECT * FROM stock_movements WHERE source_transaction_id=? AND condition='good'").bind(tx.id).all()).results;
    if(!movements.length) return fail("চালানের মূল Stock Movement পাওয়া যায়নি; বাতিল করা হয়নি।",409);
    const productIds=[...new Set(movements.map(m=>m.product_id))];
    for(const productId of productIds) {
      const later=await env.DB.prepare("SELECT COUNT(*) n FROM stock_movements WHERE product_id=? AND created_at>=? AND COALESCE(source_transaction_id,'')<>?").bind(productId,tx.created_at,tx.id).first();
      if(Number(later?.n||0)>0) return fail("এই চালানের পর একই পণ্যে নতুন স্টক লেনদেন হয়েছে। ভুল স্টক/গড় ক্রয়মূল্য এড়াতে আগে হিসাব মিলিয়ে নিন; Reversal করা হয়নি।",409);
    }
    if(tx.kind==="purchase") {
      const totals=new Map();
      for(const mv of movements) totals.set(mv.product_id,(totals.get(mv.product_id)||0)+Number(mv.quantity_in)-Number(mv.quantity_out));
      for(const [productId,remove] of totals) {
        const current=await env.DB.prepare("SELECT COALESCE(SUM(quantity_in-quantity_out),0) qty FROM stock_movements WHERE product_id=? AND condition='good'").bind(productId).first();
        if(remove>0 && Number(current.qty)<remove) return fail("এই ক্রয়ের পণ্যের পর্যাপ্ত ভালো স্টক নেই। নিরাপদে বাতিল করা যাচ্ছে না।",409);
      }
    }
    const entries=(await env.DB.prepare("SELECT * FROM journal_entries WHERE source_id=? AND status='posted'").bind(tx.id).all()).results;
    if(!entries.length) return fail("চালানের Journal Entry পাওয়া যায়নি; বাতিল করা হয়নি।",409);
    const statements=[];
    for(const entry of entries) {
      const lines=(await env.DB.prepare("SELECT * FROM journal_lines WHERE journal_entry_id=?").bind(entry.id).all()).results;
      const revId=id();
      statements.push(env.DB.prepare("UPDATE journal_entries SET status='reversed' WHERE id=?").bind(entry.id));
      statements.push(env.DB.prepare("INSERT INTO journal_entries(id,entry_date,source_type,source_id,memo) VALUES(?,?,?,?,?)").bind(revId,date,"transaction_reversal",tx.id,"Reversal of "+tx.transaction_no));
      for(const line of lines) statements.push(env.DB.prepare("INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit,party_id,product_id) VALUES(?,?,?,?,?,?,?,?)").bind(id(),revId,line.account_code,line.account_name,line.credit,line.debit,line.party_id,line.product_id));
    }
    for(const mv of movements) statements.push(env.DB.prepare("INSERT INTO stock_movements(id,product_id,movement_date,movement_type,quantity_in,quantity_out,unit_cost,condition,source_transaction_id,notes) VALUES(?,?,?,?,?,?,?,?,?,?)").bind(id(),mv.product_id,date,"adjustment",mv.quantity_out,mv.quantity_in,mv.unit_cost,"good",tx.id,"Reversal of "+tx.transaction_no));
    statements.push(env.DB.prepare("UPDATE business_transactions SET status='cancelled' WHERE id=?").bind(tx.id));
    statements.push(env.DB.prepare("INSERT INTO audit_log(id,user_id,action,entity_type,entity_id,before_json,after_json) VALUES(?,?,?,?,?,?,?)").bind(id(),user.id,"reverse","business_transaction",tx.id,JSON.stringify({status:"posted"}),JSON.stringify({status:"cancelled",reversal_date:date})));
    await env.DB.batch(statements);
    return json({ok:true,id:tx.id,reversal_date:date});
  }
  if (path === "/api/transactions" && method === "DELETE") {
    if(user.role!=="owner") return fail("শুধু Owner বাতিল করতে পারবেন।",403);
    const txid=url.searchParams.get("id"); if(!txid) return fail("লেনদেনের ID দিন।");
    return fail("Posted transaction delete করা যাবে না। Details / Print থেকে Owner-only Reversal ব্যবহার করুন; শুধু unpaid purchase/sale invoice এবং কোনো matching return না থাকলে অনুমতি দেওয়া হবে।",409);
  }
  return fail("API route পাওয়া যায়নি।",404);
}
export default {
  async fetch(request, env) {
    const url=new URL(request.url);
    if(url.pathname.startsWith("/api/")) {
      try { return await handleApi(request,env); }
      catch(e) { console.error("DBM_API_ERROR", { path: url.pathname, message: String(e), stack: e?.stack || null }); return json({error:"সার্ভার ত্রুটি হয়েছে।",detail:env.ENVIRONMENT==="development"?String(e):undefined},500); }
    }
    return env.ASSETS.fetch(request);
  }
};