(function(){
const $=s=>document.querySelector(s),form=$('#accountForm'),params=new URLSearchParams(location.search);
const mode=params.get('mode')||'login',registering=mode==='register',forgot=mode==='forgot',resetting=mode==='reset',token=params.get('token')||'';
function esc(v){return String(v==null?'':v).replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]))}
function msg(v){$('#accountMsg').textContent=v}
function setVisible(selector,show){$(selector).hidden=!show}
$('#accountTitle').textContent=registering?'إنشاء حساب جديد':forgot?'استعادة كلمة المرور':resetting?'تعيين كلمة مرور جديدة':'تسجيل الدخول';
$('#accountSubmit').textContent=registering?'إنشاء حساب جديد':forgot?'إرسال رابط الاستعادة':resetting?'حفظ كلمة المرور الجديدة':'تسجيل الدخول';
setVisible('#confirmField',registering||resetting);
setVisible('#termsField',registering);
setVisible('#rememberField',!registering&&!forgot&&!resetting);
form.elements.confirmPassword.required=registering||resetting;
form.elements.acceptTerms.required=registering;
form.elements.password.required=!forgot;
form.elements.password.autocomplete=registering||resetting?'new-password':'current-password';
if(forgot){form.querySelector('label:has([name="password"])').hidden=true;setVisible('#forgotLink',false);setVisible('#socialButtons',false);setVisible('#providerInfo',false);setVisible('#accountSwitch',false)}
if(resetting){form.elements.email.closest('label').hidden=true;form.elements.email.required=false;form.elements.password.closest('label').querySelector('input').placeholder='كلمة المرور الجديدة';form.elements.confirmPassword.closest('label').querySelector('input').placeholder='أكد كلمة المرور الجديدة';setVisible('#forgotLink',false);setVisible('#socialButtons',false);setVisible('#providerInfo',false);setVisible('#accountSwitch',false);if(!token){form.hidden=true;msg('رابط الاستعادة غير صالح. اطلب رابطًا جديدًا.');}}
if(registering){setVisible('#forgotLink',false);$('#accountSwitch').innerHTML='لديك حساب بالفعل؟ <a href="/account.html">تسجيل الدخول</a>'}
else if(!forgot&&!resetting){$('#accountSwitch').innerHTML='ليس لديك حساب؟ <a href="/account.html?mode=register">إنشاء حساب جديد</a>'}
async function providers(){try{const r=await fetch('/api/auth/providers'),p=await r.json(),available=!!(p.google||p.facebook);$('#socialButtons').hidden=!available;$('#googleLogin').hidden=!p.google;$('#facebookLogin').hidden=!p.facebook;$('#providerInfo').hidden=available}catch(e){}}
async function loadOrders(){const r=await fetch('/api/customer/orders');if(!r.ok)return;const d=await r.json();if(!d.orders.length){$('#myOrders').hidden=true;return}const labels={Pending:'قيد المراجعة',Processing:'قيد التنفيذ',Completed:'مكتمل',Cancelled:'ملغي'};$('#ordersList').innerHTML=d.orders.map(o=>'<article class="account-order"><strong>'+esc(o.product_name)+'</strong><p>'+esc(o.package_label)+'</p><p>رقم الطلب: '+esc(o.order_code)+'</p><p>الحالة: '+esc(labels[o.status]||o.status)+'</p><small>'+esc(o.created_at)+'</small></article>').join('');$('#myOrders').hidden=false}
async function check(){const r=await fetch('/api/auth/me'),d=await r.json();if(d.authenticated){form.hidden=true;$('#forgotLink').hidden=true;$('#socialButtons').hidden=true;$('#accountSwitch').hidden=true;$('#accountTitle').textContent='أهلاً بك في DRAGON TOPUP';await loadOrders();if(params.get('return')==='shop')location.href='/';else if(params.get('return')==='cart')location.href='/?page=cart';return true}return false}
form.onsubmit=async e=>{e.preventDefault();const b=Object.fromEntries(new FormData(form));if((registering||resetting)&&b.password!==b.confirmPassword){msg('كلمتا المرور غير متطابقتين.');return}if(registering&&!b.acceptTerms){msg('يرجى الموافقة على الشروط والأحكام.');return}let endpoint='/api/auth/'+mode,payload=b;if(forgot){endpoint='/api/auth/forgot-password';payload={email:b.email}}if(resetting){endpoint='/api/auth/reset-password';payload={token,password:b.password}}$('#accountSubmit').disabled=true;msg('جارٍ المعالجة...');try{const r=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}),d=await r.json();if(!r.ok)throw Error(d.error||'تعذر إتمام العملية');if(forgot){msg(d.message||'إذا كان البريد مسجلًا، ستصلك رسالة استعادة خلال دقائق.');form.reset();return}if(resetting){msg(d.message||'تم تغيير كلمة المرور بنجاح.');form.hidden=true;$('#accountSwitch').innerHTML='<a href="/account.html">العودة لتسجيل الدخول</a>';$('#accountSwitch').hidden=false;return}if(params.get('return')==='shop')location.href='/';else if(params.get('return')==='cart')location.href='/?page=cart';else await check()}catch(x){msg(x.message)}finally{$('#accountSubmit').disabled=false}};
$('#forgotLink').onclick=e=>{e.preventDefault();location.href='/account.html?mode=forgot'};
$('#logoutButton').onclick=async()=>{await fetch('/api/auth/logout',{method:'POST'});location.href='/account.html'};
if(!registering&&!forgot&&!resetting){providers();check()}
})();