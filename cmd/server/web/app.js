const $=id=>document.getElementById(id);
let devices=[],currentDevice=null,currentPage="overview",toastTimer=null,updateResults={},checkedUpdates={},scanResults=[],scanConfig={};
async function api(path,options={}){const r=await fetch(path,{credentials:"same-origin",headers:{"Content-Type":"application/json",...(options.headers||{})},...options});let data={};try{data=await r.json()}catch{}if(!r.ok)throw new Error(data.error||"Wystąpił błąd");return data}
function show(id){["setup-view","login-view","app-view"].forEach(x=>$(x).classList.toggle("hidden",x!==id))}
function notify(msg){const el=$("toast");el.textContent=msg;el.classList.remove("hidden");clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.classList.add("hidden"),3200)}
function escapeHTML(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function date(v){if(!v)return "—";const d=new Date(v);return isNaN(d)?String(v):d.toLocaleString("pl-PL")}
function page(name){currentPage=name;document.querySelectorAll(".page").forEach(x=>x.classList.add("hidden"));const el=$(name+"-page");if(el)el.classList.remove("hidden");document.querySelectorAll("#main-nav a").forEach(a=>a.classList.toggle("active",a.dataset.page===name));const titles={overview:"Przegląd infrastruktury",devices:"Flota urządzeń",security:"Bezpieczeństwo",upgrades:"Aktualizacje",backups:"Kopie zapasowe",logs:"Zdarzenia i logi",commands:"Komendy",scan:"Wyszukiwanie urządzeń"};$("page-title").textContent=titles[name]||"MikroTik Central";if(name==="backups")loadBackups();if(name==="logs")loadLogs();if(name==="security"||name==="upgrades")renderVersionViews();if(name==="commands")fillCommandDevices();location.hash=name}
async function init(){try{const s=await api("/api/setup/status");if(s.setup_required){show("setup-view");return}await refresh()}catch(e){show("login-view");$("login-error").textContent="Nie można połączyć się z API: "+e.message}}
async function refresh(){try{const d=await api("/api/dashboard");$("total").textContent=d.devices_total;$("online").textContent=d.devices_online;$("offline").textContent=d.devices_offline;await loadDevices();await Promise.all(devices.map(d=>api("/api/devices/"+d.id+"/resource").catch(()=>null)));await loadDevices();$("last-refresh").textContent=new Date().toLocaleTimeString("pl-PL",{hour:"2-digit",minute:"2-digit"});show("app-view");page(currentPage)}catch(e){show("login-view")}}
async function loadDevices(){const d=await api("/api/devices");devices=d.items||[];renderDevices();renderOverview();fillCommandDevices()}
function renderScanResults(){
 const q=($("scan-filter")?.value||"").toLowerCase();
 const rows=scanResults.filter(x=>([x.ip,x.identity,x.model,x.routeros,x.method,x.found_by].join(" ").toLowerCase()).includes(q));
 $("scan-results").innerHTML=rows.length?rows.map(x=>{
  const inFleet=devices.some(d=>d.address===x.ip);
  const restPort=(x.open_ports||[]).includes(80)?80:((x.open_ports||[]).includes(443)?443:0);const canAdd=!!restPort&&x.rest.startsWith("Dostępny")&&!inFleet;
  return '<tr><td class="scan-ip">'+escapeHTML(x.ip)+'</td><td>'+escapeHTML(x.identity)+'</td><td>'+escapeHTML(x.model)+'</td><td>'+escapeHTML(x.routeros)+'</td><td><span class="scan-chip '+(x.ssh?"scan-chip-ok":"scan-chip-muted")+'">'+(x.ssh?"Dostępny":"—")+'</span></td><td><span class="scan-chip '+(x.rest.startsWith("Dostępny")?"scan-chip-ok":"scan-chip-muted")+'">'+escapeHTML(x.rest)+'</span></td><td>'+escapeHTML(x.method)+'</td><td>'+date(x.last_seen)+'</td><td>'+escapeHTML(x.found_by)+'</td><td><span class="status good">Online</span></td><td>'+(inFleet?'<span class="scan-in-fleet">We flocie</span>':canAdd?'<button class="secondary scan-add" data-scan-add="'+escapeHTML(x.ip)+'">＋ Dodaj</button>':'<span class="scan-in-fleet">—</span>')+'</td></tr>';
 }).join(""):'<tr><td colspan="11" class="scan-empty">'+(scanResults.length?"Brak wyników dla podanego filtra.":"Nie znaleziono aktywnych hostów w wybranym zakresie.")+'</td></tr>';
 $("scan-results-caption").textContent=scanResults.length+" wykrytych hostów · "+rows.length+" widocznych";
}
async function runNetworkScan(e){
 e.preventDefault();const f=new FormData($("scan-form")),body=Object.fromEntries(f.entries());
 body.timeout_ms=Number(body.timeout_ms);body.workers=Number(body.workers);body.tls_skip_verify=f.has("tls_skip_verify");
 $("scan-error").textContent="";$("scan-submit").disabled=true;$("scan-submit").textContent="Skanowanie…";$("scan-progress").classList.remove("hidden");$("scan-summary").classList.add("hidden");
 $("scan-results").innerHTML='<tr><td colspan="11" class="scan-empty">Trwa wykrywanie hostów i usług…</td></tr>';
 try{const result=await api("/api/scan-network",{method:"POST",body:JSON.stringify(body)});scanResults=result.items||[];scanConfig={username:body.username,password:body.password,tls_skip_verify:body.tls_skip_verify};
 $("scan-count").textContent=Number(result.scanned||0).toLocaleString("pl-PL");$("scan-found").textContent=Number(result.found||0).toLocaleString("pl-PL");$("scan-range").textContent=result.cidr||body.cidr;$("scan-summary").classList.remove("hidden");$("scan-filter").value="";renderScanResults();notify("Skanowanie zakończone · wykryto "+scanResults.length+" hostów");
 }catch(err){$("scan-error").textContent=err.message;$("scan-results").innerHTML='<tr><td colspan="11" class="scan-empty">Skanowanie nie powiodło się. Sprawdź zakres i konfigurację.</td></tr>'}
 finally{$("scan-progress").classList.add("hidden");$("scan-submit").disabled=false;$("scan-submit").textContent="⌕ Rozpocznij skanowanie"}
}
function addScannedToFleet(ip){
 const item=scanResults.find(x=>x.ip===ip);if(!item)return;openModal();const form=$("device-form");
 form.elements.name.value=item.identity!=="—"?item.identity:"MikroTik "+item.ip;form.elements.address.value=item.ip;form.elements.port.value=(item.open_ports||[]).includes(80)?"80":"443";
 form.elements.username.value=scanConfig.username||"";form.elements.password.value=scanConfig.password||"";form.elements.tls_skip_verify.checked=!!scanConfig.tls_skip_verify;
 $("device-form-error").textContent="Uzupełnij login i hasło RouterOS, jeśli nie zostały podane podczas skanowania.";
}
function status(d){return d.status==="online"?"Online":d.status==="offline"?"Offline":d.status==="error"?"Błąd":"Nieznany"}
function statusClass(d){return d.status==="online"?"good":d.status==="offline"||d.status==="error"?"bad":"neutral"}
function deviceCard(d){return '<article class="device-row" data-device="'+d.id+'"><div class="device-symbol">◈</div><div class="device-main"><b>'+escapeHTML(d.name)+'</b><small>'+escapeHTML(d.address)+':'+d.port+' · '+escapeHTML(d.location||"Bez lokalizacji")+'</small></div><span class="status '+statusClass(d)+'">'+status(d)+'</span><span class="device-version">'+escapeHTML(d.model||d.routeros_version||"RouterOS")+'</span><button class="secondary row-open" data-device="'+d.id+'">Szczegóły →</button></article>'}
function renderDevices(){const q=($("device-search")?.value||"").toLowerCase();const list=devices.filter(d=>(d.name+" "+d.address+" "+d.location).toLowerCase().includes(q));$("devices-list").innerHTML=list.length?list.map(deviceCard).join(""):'<div class="empty">Nie dodano urządzeń. Użyj „Dodaj urządzenie”, aby połączyć panel z RouterOS.</div>'}
function renderOverview(){$("overview-devices").innerHTML=devices.length?devices.slice(0,6).map(deviceCard).join(""):'<div class="empty"><div class="empty-icon">◈</div><b>Nie dodano jeszcze urządzeń</b><p>Dodaj MikroTik z dostępnym RouterOS REST API przez HTTP.</p></div>'}
function fillCommandDevices(){const sel=$("command-device");if(!sel)return;const old=sel.value;sel.innerHTML=devices.map(d=>'<option value="'+d.id+'">'+escapeHTML(d.name)+' · '+escapeHTML(d.address)+'</option>').join("");if(old)sel.value=old}
function openModal(){$("device-modal").classList.remove("hidden");$("device-form-error").textContent="";$("test-output").classList.add("hidden")}
function closeModal(){$("device-modal").classList.add("hidden")}
async function testDevice(){const f=new FormData($("device-form"));const body=Object.fromEntries(f.entries());body.port=Number(body.port);body.tls_skip_verify=f.has("tls_skip_verify");$("test-device").disabled=true;$("test-device").textContent="Testowanie…";$("device-form-error").textContent="";try{const d=await api("/api/devices/test",{method:"POST",body:JSON.stringify(body)});$("test-output").textContent=JSON.stringify(d.resource,null,2);$("test-output").classList.remove("hidden");notify("Połączenie RouterOS działa")}catch(e){$("device-form-error").textContent=e.message}finally{$("test-device").disabled=false;$("test-device").textContent="Testuj połączenie"}}
async function addDevice(e){e.preventDefault();const f=new FormData(e.currentTarget),body=Object.fromEntries(f.entries());body.port=Number(body.port);body.tls_skip_verify=f.has("tls_skip_verify");try{await api("/api/devices",{method:"POST",body:JSON.stringify(body)});closeModal();e.currentTarget.reset();await refresh();notify("Urządzenie zapisane")}catch(err){$("device-form-error").textContent=err.message}}
async function openDevice(id){try{currentDevice=devices.find(d=>d.id===Number(id));if(!currentDevice)throw new Error("Nie znaleziono urządzenia");page("device");$("device-page").classList.remove("hidden");$("device-detail").innerHTML='<div class="panel"><h2>'+escapeHTML(currentDevice.name)+'</h2><p>'+escapeHTML(currentDevice.address)+':'+currentDevice.port+' · '+escapeHTML(currentDevice.location||"")+'</p><span class="status '+statusClass(currentDevice)+'">'+status(currentDevice)+'</span></div>';$("resource-output").textContent="Pobieranie…";$("interface-list").textContent="Pobieranie…";await refreshDevice()}catch(e){notify(e.message)}}
async function refreshDevice(){
 if(!currentDevice)return;
 try{
  const [res,ifs,network,firewall]=await Promise.all([
   api("/api/devices/"+currentDevice.id+"/resource"),
   api("/api/devices/"+currentDevice.id+"/interfaces"),
   api("/api/devices/"+currentDevice.id+"/network"),
   api("/api/devices/"+currentDevice.id+"/firewall")
  ]);
  const obj=typeof res.resource==="string"?JSON.parse(res.resource):res.resource;
  $("resource-output").textContent=JSON.stringify(obj,null,2);
  const arr=Array.isArray(ifs.items)?ifs.items:(typeof ifs.items==="string"?JSON.parse(ifs.items):[]);
  $("interface-list").innerHTML=Array.isArray(arr)?'<div class="table-wrap"><table><thead><tr><th>Nazwa</th><th>Typ</th><th>MTU</th><th>Stan</th><th>Akcja</th></tr></thead><tbody>'+arr.map(x=>'<tr><td>'+escapeHTML(x.name)+'</td><td>'+escapeHTML(x.type)+'</td><td>'+escapeHTML(x.mtu)+'</td><td>'+((String(x.disabled)==="true")?"Wyłączony":(String(x.running)==="true"?"Running":"—"))+'</td><td><button class="secondary small" data-interface-toggle="'+escapeHTML(x[".id"]||"")+'" data-disabled="'+(String(x.disabled)!=="true")+'">'+(String(x.disabled)==="true"?"Włącz":"Wyłącz")+'</button></td></tr>').join("")+'</tbody></table></div>':'<pre>'+escapeHTML(JSON.stringify(arr,null,2))+'</pre>';
  $("network-output").textContent=JSON.stringify(network.items,null,2);
  const fw=firewall.items||{};
  $("firewall-output").innerHTML=["filter","nat","mangle"].map(table=>{
   let rows=[];try{rows=Array.isArray(fw[table])?fw[table]:JSON.parse(fw[table]||"[]")}catch{}
   return '<h4>'+table.toUpperCase()+'</h4>'+(rows.length?'<div class="table-wrap"><table><thead><tr><th>Chain</th><th>Action</th><th>Match</th><th>Komentarz</th><th></th></tr></thead><tbody>'+rows.map(x=>'<tr><td>'+escapeHTML(x.chain)+'</td><td>'+escapeHTML(x.action)+'</td><td>'+escapeHTML([x.protocol,x["dst-port"],x["src-address-list"],x["in-interface-list"]].filter(Boolean).join(" · "))+'</td><td>'+escapeHTML(x.comment)+'</td><td><button class="danger small" data-firewall-delete="'+escapeHTML(x[".id"]||"")+'" data-firewall-table="'+table+'">Usuń</button></td></tr>').join("")+'</tbody></table></div>':'<p class="muted tiny">Brak reguł lub brak uprawnień do odczytu.</p>');
  }).join("");
  await loadDevices();
 }catch(e){$("resource-output").textContent=e.message;$("interface-list").textContent="Nie udało się odczytać danych urządzenia";notify(e.message)}
}
async function toggleInterface(id,disabled){if(!currentDevice||!id)return;if(!confirm((disabled?"Wyłączyć":"Włączyć")+" interfejs "+id+" na "+currentDevice.name+"?"))return;try{await api("/api/devices/"+currentDevice.id+"/interfaces/toggle",{method:"POST",body:JSON.stringify({id,disabled})});notify("Zmieniono stan interfejsu");await refreshDevice()}catch(e){notify(e.message)}}
async function removeFirewallRule(table,ruleID){if(!currentDevice||!ruleID)return;if(!confirm("Usunąć regułę "+ruleID+" z tabeli "+table+" na "+currentDevice.name+"?"))return;try{await api("/api/devices/"+currentDevice.id+"/firewall/"+table+"/"+encodeURIComponent(ruleID),{method:"DELETE"});notify("Reguła firewall usunięta");await refreshDevice()}catch(e){notify(e.message)}}
async function addFirewallRule(e){e.preventDefault();if(!currentDevice)return;const f=new FormData(e.currentTarget),body=Object.fromEntries(f.entries());for(const k of Object.keys(body))if(!body[k])delete body[k];$("firewall-error").textContent="";try{await api("/api/devices/"+currentDevice.id+"/firewall",{method:"POST",body:JSON.stringify(body)});notify("Reguła dodana do RouterOS");e.currentTarget.reset();await refreshDevice()}catch(err){$("firewall-error").textContent=err.message}}

async function restartDevice(){if(!currentDevice)return;if(!confirm("Wysłać polecenie /system reboot do "+currentDevice.name+"? Urządzenie utraci łączność na czas restartu."))return;try{await api("/api/devices/"+currentDevice.id+"/restart",{method:"POST"});notify("Polecenie restartu wysłane");}catch(e){notify(e.message)}}
async function deleteDevice(){if(!currentDevice||!confirm("Usunąć urządzenie "+currentDevice.name+" z panelu?"))return;try{await api("/api/devices/"+currentDevice.id,{method:"DELETE"});currentDevice=null;await loadDevices();page("devices");notify("Urządzenie usunięte")}catch(e){notify(e.message)}}
async function backupDevice(){if(!currentDevice)return;try{const r=await api("/api/devices/"+currentDevice.id+"/backup",{method:"POST"});notify("Backup zapisany: "+r.filename);await loadBackups()}catch(e){notify(e.message)}}
async function loadBackups(){try{const d=await api("/api/backups");const items=d.items||[];$("backups-list").innerHTML=items.length?items.map(x=>'<article class="device-row"><div class="device-symbol">⇩</div><div class="device-main"><b>'+escapeHTML(x.filename)+'</b><small>'+date(x.modified_at)+' · '+Number(x.size).toLocaleString("pl-PL")+' B</small></div><span class="status good">Zapisano</span><a class="secondary row-open" href="/api/backups/'+encodeURIComponent(x.filename)+'">Pobierz ↓</a></article>').join(""):'<div class="empty">Nie ma jeszcze kopii zapasowych. Utwórz backup z widoku urządzenia.</div>'}catch(e){$("backups-list").innerHTML='<div class="empty">'+escapeHTML(e.message)+'</div>'}}
async function loadLogs(){try{const d=await api("/api/logs");$("logs-list").innerHTML=(d.items||[]).length?d.items.map(x=>'<article class="log-row"><time>'+date(x.created_at)+'</time><b>'+escapeHTML(x.action)+'</b><span>'+escapeHTML(x.username)+'</span><p>'+escapeHTML(x.details)+'</p></article>').join(""):'<div class="empty">Brak zarejestrowanych operacji.</div>'}catch(e){$("logs-list").innerHTML='<div class="empty">'+escapeHTML(e.message)+'</div>'}}
async function renderVersionViews(){
 if(currentPage==="security"){
  if(!devices.length){$("security-list").innerHTML='<div class="empty">Najpierw dodaj urządzenia do floty.</div>';return}
  $("security-list").innerHTML='<div class="empty">Odczytuję usługi i reguły firewall bezpośrednio z RouterOS…</div>';
  const results=await Promise.all(devices.map(async d=>{try{return {d,data:await api("/api/devices/"+d.id+"/security")}}catch(e){return {d,error:e.message}}}));
  $("security-list").innerHTML=results.map(x=>'<article class="panel"><div class="device-row-head"><b>'+escapeHTML(x.d.name)+'</b><span class="status '+statusClass(x.d)+'">'+status(x.d)+'</span></div>'+(x.error?'<p class="error">'+escapeHTML(x.error)+'</p>':(x.data.findings||[]).length?(x.data.findings||[]).map(f=>'<div class="finding '+(f.severity==="high"?"finding-high":"finding-medium")+'"><b>'+escapeHTML(f.title)+'</b><p>'+escapeHTML(f.detail)+'</p></div>').join(""):'<p class="good-text">Nie wykryto podstawowych problemów w odczytanych usługach i regułach firewall.</p>')+'</article>').join("");
 }
 if(currentPage==="upgrades"){
  $("upgrade-list").innerHTML=devices.length?devices.map(d=>'<article class="device-row"><div class="device-symbol">⇧</div><div class="device-main"><b>'+escapeHTML(d.name)+'</b><small>'+escapeHTML(d.address)+' · RouterOS '+escapeHTML(d.routeros_version||"wersja nieodczytana")+'</small><small id="update-result-'+d.id+'">'+escapeHTML(updateResults[d.id]||"Nie sprawdzono dostępności aktualizacji")+'</small></div><button class="secondary" data-check-update="'+d.id+'">Sprawdź</button>'+(checkedUpdates[d.id]?'<button class="primary small" data-install-update="'+d.id+'">Instaluj</button>':'')+'</article>').join(""):'<div class="empty">Najpierw dodaj urządzenia do floty.</div>';
 }
}
async function runCommand(){const id=$("command-device").value;if(!id){notify("Dodaj i wybierz urządzenie");return}const command=$("command-template").value;$("command-output").textContent="Wykonywanie…";try{const d=await api("/api/devices/"+id+"/command",{method:"POST",body:JSON.stringify({command})});$("command-output").textContent=JSON.stringify(d.output,null,2)}catch(e){$("command-output").textContent=e.message}}
$("scan-form").addEventListener("submit",runNetworkScan);$("scan-filter").addEventListener("input",renderScanResults);
$("setup-form").addEventListener("submit",async e=>{e.preventDefault();$("setup-error").textContent="";const f=new FormData(e.currentTarget);try{await api("/api/setup/complete",{method:"POST",body:JSON.stringify({username:f.get("username"),password:f.get("password"),confirm_password:f.get("confirm_password")})});await refresh()}catch(err){$("setup-error").textContent=err.message}});
$("login-form").addEventListener("submit",async e=>{e.preventDefault();$("login-error").textContent="";const f=new FormData(e.currentTarget);try{await api("/api/auth/login",{method:"POST",body:JSON.stringify({username:f.get("username"),password:f.get("password")})});await refresh()}catch(err){$("login-error").textContent=err.message}});
$("main-nav").addEventListener("click",e=>{const a=e.target.closest("[data-page]");if(a){e.preventDefault();page(a.dataset.page)}});
document.addEventListener("click",async e=>{
 const add=e.target.closest('[data-action="add-device"]');if(add)openModal();
 const scanAdd=e.target.closest("[data-scan-add]");if(scanAdd)addScannedToFleet(scanAdd.dataset.scanAdd);
 const port=e.target.closest("[data-interface-toggle]");if(port)toggleInterface(port.dataset.interfaceToggle,port.dataset.disabled==="true");
 const fwdel=e.target.closest("[data-firewall-delete]");if(fwdel)removeFirewallRule(fwdel.dataset.firewallTable,fwdel.dataset.firewallDelete);
 const check=e.target.closest("[data-check-update]");if(check){const id=check.dataset.checkUpdate;check.disabled=true;check.textContent="Sprawdzam…";try{const r=await api("/api/devices/"+id+"/update/check",{method:"POST"});const raw=JSON.stringify(r.result);const latest=(raw.match(/latest-version["\s:]+([^",}]+)/i)||[])[1];const current=(raw.match(/current-version["\s:]+([^",}]+)/i)||[])[1];checkedUpdates[id]=!!(latest&&current&&latest!==current);updateResults[id]=checkedUpdates[id]?"Dostępna wersja: "+latest:"Brak potwierdzonej nowszej wersji. "+raw;const target=$("update-result-"+id);if(target)target.textContent=updateResults[id];notify("Odczytano odpowiedź serwera aktualizacji")}catch(err){updateResults[id]="Błąd: "+err.message;const target=$("update-result-"+id);if(target)target.textContent=updateResults[id];notify(err.message)}finally{check.disabled=false;check.textContent="Sprawdź"}}
 const install=e.target.closest("[data-install-update]");if(install){const id=install.dataset.installUpdate;const d=devices.find(x=>x.id===Number(id));if(!confirm("Uruchomić instalację aktualizacji RouterOS na "+(d?.name||"urządzeniu")+"? Urządzenie może się zrestartować i chwilowo utracić łączność."))return;install.disabled=true;try{const r=await api("/api/devices/"+id+"/update/install",{method:"POST"});notify("Polecenie instalacji wysłane do RouterOS");updateResults[id]="Instalacja uruchomiona: "+JSON.stringify(r.result);const target=$("update-result-"+id);if(target)target.textContent=updateResults[id]}catch(err){notify(err.message)}finally{install.disabled=false}}
 const row=e.target.closest("[data-device]");if(row&&row.dataset.device&&currentPage!=="device")openDevice(row.dataset.device)
});
$("device-form").addEventListener("submit",addDevice);$("firewall-form").addEventListener("submit",addFirewallRule);$("test-device").addEventListener("click",testDevice);$("modal-close").addEventListener("click",closeModal);$("device-modal").addEventListener("click",e=>{if(e.target.id==="device-modal")closeModal()});
$("device-refresh").addEventListener("click",refreshDevice);$("device-backup").addEventListener("click",backupDevice);$("device-restart").addEventListener("click",restartDevice);$("device-delete").addEventListener("click",deleteDevice);$("back-devices").addEventListener("click",()=>page("devices"));
$("refresh-all").addEventListener("click",refresh);$("reload-devices").addEventListener("click",loadDevices);$("device-search").addEventListener("input",renderDevices);
$("reload-backups").addEventListener("click",loadBackups);$("reload-logs").addEventListener("click",loadLogs);$("run-command").addEventListener("click",runCommand);$("security-refresh").addEventListener("click",()=>{renderVersionViews();notify("Odświeżono dane wersji z bazy panelu")});
$("logout")?.addEventListener("click",async()=>{await api("/api/auth/logout",{method:"POST"});show("login-view")});
document.addEventListener("keydown",e=>{if(e.key==="Escape")closeModal()});
init();
