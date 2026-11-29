const $=id=>document.getElementById(id);
async function api(path,options={}){const r=await fetch(path,{credentials:"same-origin",headers:{"Content-Type":"application/json",...(options.headers||{})},...options});let data={};try{data=await r.json()}catch{}if(!r.ok)throw new Error(data.error||"Wystąpił błąd");return data}
function show(id){["setup-view","login-view","dashboard-view"].forEach(x=>$(x).classList.toggle("hidden",x!==id))}
async function refresh(){try{const d=await api("/api/dashboard");$("total").textContent=d.devices_total;$("online").textContent=d.devices_online;$("offline").textContent=d.devices_offline;show("dashboard-view")}catch{show("login-view")}}
async function init(){try{const s=await api("/api/setup/status");if(s.setup_required)show("setup-view");else await refresh()}catch(e){show("setup-view");$("setup-error").textContent="Nie można połączyć się z API: "+e.message}}
$("setup-form").addEventListener("submit",async e=>{e.preventDefault();$("setup-error").textContent="";const f=new FormData(e.currentTarget);try{await api("/api/setup/complete",{method:"POST",body:JSON.stringify({username:f.get("username"),password:f.get("password"),confirm_password:f.get("confirm_password")})});await refresh()}catch(err){$("setup-error").textContent=err.message}});
$("login-form").addEventListener("submit",async e=>{e.preventDefault();$("login-error").textContent="";const f=new FormData(e.currentTarget);try{await api("/api/auth/login",{method:"POST",body:JSON.stringify({username:f.get("username"),password:f.get("password")})});await refresh()}catch(err){$("login-error").textContent=err.message}});
$("logout").addEventListener("click",async()=>{await api("/api/auth/logout",{method:"POST"});show("login-view")});
init();
