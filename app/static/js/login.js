f.onsubmit=async e=>{e.preventDefault();const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'decoyx'},body:JSON.stringify({username:u.value,password:pw.value})});
if(r.ok)location='/';else document.getElementById('e').textContent=(await r.json()).error}
