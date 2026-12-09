let catalog=[];
const $=s=>document.querySelector(s);
async function loadCatalog(){try{const r=await fetch('/api/catalog');catalog=await r.json();render(catalog)}catch(e){$('#catalogGrid').innerHTML='<div class="empty">Store is getting ready. Please check back soon.</div>'}}
function render(items){const grid=$('#catalogGrid');if(!items.length){grid.innerHTML='<div class="empty">No products published yet. Please check back soon.</div>';return}
grid.innerHTML=items.map(p=>`<article class="product"><div class="cat">${esc(p.category)}</div><h3>${esc(p.name)}</h3><p>${esc(p.description||'Available by manual order. Contact support for details.')}</p>${p.packages.length?`<select aria-label="Package" id="p-${p.id}">${p.packages.map(x=>`<option value="${x.id}">${esc(x.label)} — ${Number(x.price).toFixed(2)} ${esc(x.currency)}</option>`).join('')}</select><button data-order="${p.id}">ORDER NOW ↗</button>`:'<p class="hint">Packages will be added soon.</p>'}</article>`).join('');
grid.querySelectorAll('[data-order]').forEach(b=>b.onclick=()=>openOrder(Number(b.dataset.order)))}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function openOrder(id){const p=catalog.find(x=>x.id===id);$('#modalTitle').textContent=p.name;$('#packageId').value=$(`#p-${id}`).value;$('#modal').classList.remove('hidden');$('#formMsg').textContent=''}
$('#close').onclick=()=>$('#modal').classList.add('hidden');$('#modal').onclick=e=>{if(e.target.id==='modal')$('#modal').classList.add('hidden')};
$('#orderForm').onsubmit=async e=>{e.preventDefault();const data=Object.fromEntries(new FormData(e.target));data.packageId=$('#packageId').value;$('#formMsg').textContent='Submitting…';try{const r=await fetch('/api/orders',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});const out=await r.json();if(!r.ok)throw Error(out.error);$('#formMsg').textContent=`Order received! Your reference is ${out.orderCode}. Save this code.`;e.target.reset()}catch(err){$('#formMsg').textContent=err.message}};
$('#search').oninput=e=>{const q=e.target.value.toLowerCase();render(catalog.filter(p=>(p.name+' '+p.category+' '+p.description).toLowerCase().includes(q)))};
$('#year').textContent=new Date().getFullYear();
$('#lang').onclick=()=>{const ar=document.documentElement.lang!=='ar';document.documentElement.lang=ar?'ar':'en';document.documentElement.dir=ar?'rtl':'ltr';document.querySelectorAll('[data-en]').forEach(el=>el.textContent=ar?el.dataset.ar:el.dataset.en);$('#lang').textContent=ar?'English':'العربية'};
loadCatalog();
