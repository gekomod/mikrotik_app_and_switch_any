package app

import (
	"context"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"database/sql"
	"strings"
	"time"
)

type deviceInput struct {
	Name string `json:"name"`
	Address string `json:"address"`
	Port int `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	Location string `json:"location"`
	TLSSkipVerify bool `json:"tls_skip_verify"`
	Transport string `json:"transport"`
	 SNMPVersion string `json:"snmp_version"`
 SNMPLevel string `json:"snmp_level"`
 SNMPAuthProtocol string `json:"snmp_auth_protocol"`
 SNMPAuthPassword string `json:"snmp_auth_password"`
 SNMPPrivProtocol string `json:"snmp_priv_protocol"`
 SNMPPrivPassword string `json:"snmp_priv_password"`
 SNMPContextName string `json:"snmp_context_name"`
}

type storedDevice struct {
	ID int `json:"id"`
	Name string `json:"name"`
	Address string `json:"address"`
	Port int `json:"port"`
	Transport string `json:"transport"`
	SNMPVersion string `json:"snmp_version"`
	Location string `json:"location"`
	Model string `json:"model"`
	Version string `json:"routeros_version"`
	Status string `json:"status"`
	LastSeen *string `json:"last_seen"`
	TLSSkipVerify bool `json:"tls_skip_verify"`
	Username string `json:"-"`
	Password []byte `json:"-"`
 SNMPCredentials snmpCredentials `json:"-"`
}

func (s *Server) readDevice(id string) (storedDevice, error) {
	var d storedDevice
	var skip int
	err := s.db.QueryRow(`SELECT id,name,address,port,transport,snmp_version,location,model,routeros_version,status,last_seen,tls_skip_verify,username,encrypted_password FROM devices WHERE id=?`, id).
		Scan(&d.ID,&d.Name,&d.Address,&d.Port,&d.Transport,&d.SNMPVersion,&d.Location,&d.Model,&d.Version,&d.Status,&d.LastSeen,&skip,&d.Username,&d.Password)
	d.TLSSkipVerify = skip != 0
	if err != nil { return d, err }
	if len(d.Password)>0 {
 plain,e:=unseal(s.key,d.Password);if e!=nil{return d,e};d.Password=plain
 if d.Transport=="snmp" && d.SNMPVersion=="3" { if e=json.Unmarshal(plain,&d.SNMPCredentials);e!=nil{return d,e} }
}
	return d,nil
}

func (s *Server) addDevice(w http.ResponseWriter, r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	var in deviceInput
	if !decode(w,r,&in) { return }
	in.Name=strings.TrimSpace(in.Name); in.Address=strings.TrimSpace(in.Address); in.Username=strings.TrimSpace(in.Username)
	if in.Name=="" || in.Address=="" { writeError(w,400,"Nazwa i adres są wymagane"); return }
	if net.ParseIP(in.Address)==nil && (strings.ContainsAny(in.Address," /?#") || len(in.Address)>253) { writeError(w,400,"Nieprawidłowy adres hosta"); return }
	if in.Transport=="snmp" {
  if in.SNMPVersion=="" {in.SNMPVersion="2c"}
  if in.SNMPVersion!="1"&&in.SNMPVersion!="2c"&&in.SNMPVersion!="3"{writeError(w,400,"Obsługiwane wersje SNMP: v1, v2c i v3");return}
  if in.Port==0{in.Port=161};if in.Port<1||in.Port>65535{writeError(w,400,"Nieprawidłowy port SNMP");return}
  var secret []byte
  if in.SNMPVersion=="3" {
   level:=in.SNMPLevel;if level==""{level="authPriv"}
   if in.Username==""{writeError(w,400,"SNMPv3 wymaga nazwy użytkownika");return}
   if level!="noAuthNoPriv"&&level!="authNoPriv"&&level!="authPriv"{writeError(w,400,"Nieprawidłowy poziom zabezpieczeń SNMPv3");return}
   if level!="noAuthNoPriv"&&(in.SNMPAuthPassword==""||len(in.SNMPAuthPassword)<8){writeError(w,400,"Hasło uwierzytelniania SNMPv3 musi mieć co najmniej 8 znaków");return}
   if level=="authPriv"&&(in.SNMPPrivPassword==""||len(in.SNMPPrivPassword)<8){writeError(w,400,"Hasło szyfrowania SNMPv3 musi mieć co najmniej 8 znaków");return}
   if in.SNMPAuthProtocol==""{in.SNMPAuthProtocol="SHA"};if in.SNMPPrivProtocol==""{in.SNMPPrivProtocol="AES"}
   cfg:=snmpCredentials{Username:in.Username,Level:level,AuthProtocol:in.SNMPAuthProtocol,AuthPassword:in.SNMPAuthPassword,PrivProtocol:in.SNMPPrivProtocol,PrivPassword:in.SNMPPrivPassword,ContextName:in.SNMPContextName}
   var e error;secret,e=json.Marshal(cfg);if e!=nil{writeError(w,500,"Nie można przygotować danych SNMPv3");return}
   if _,e=probeSNMPWithCredentials(r.Context(),in.Address,uint16(in.Port),"","3",cfg,3*time.Second);e!=nil{writeError(w,502,"Test SNMPv3 nieudany: "+e.Error());return}
  } else {
   if in.Password==""{writeError(w,400,"Podaj community SNMP");return};secret=[]byte(in.Password)
   if _,e:=probeSNMP(r.Context(),in.Address,uint16(in.Port),in.Password,in.SNMPVersion,2*time.Second);e!=nil{writeError(w,502,"Test SNMP nieudany: "+e.Error());return}
  }
  encrypted,e:=seal(s.key,secret);if e!=nil{writeError(w,500,"Nie można zaszyfrować danych SNMP");return}
  _,e=s.db.Exec("INSERT INTO devices(name,address,port,transport,snmp_version,location,username,encrypted_password,tls_skip_verify,status) VALUES(?,?,?,'snmp',?,?,'',?,?,'online')",in.Name,in.Address,in.Port,in.SNMPVersion,in.Location,encrypted,0)
  if e!=nil{writeError(w,409,"Urządzenie o takim adresie i porcie już istnieje");return}
  s.audit(r,"device.add.snmp",in.Name+" ("+in.Address+")");write(w,201,map[string]any{"ok":true});return
 }
	if in.Username=="" || in.Password=="" { writeError(w,400,"Login i hasło RouterOS są wymagane"); return }
	if in.Transport=="" { in.Transport="http" }; if in.Transport!="http" && in.Transport!="https" { writeError(w,400,"Transport musi być HTTP lub HTTPS"); return }; if in.Port==0 { if in.Transport=="http" { in.Port=80 } else { in.Port=443 } }; if in.Port<1 || in.Port>65535 { writeError(w,400,"Nieprawidłowy port"); return }
	encrypted,err:=seal(s.key,[]byte(in.Password)); if err!=nil { writeError(w,500,"Nie można zaszyfrować hasła"); return }
	_,err=s.db.Exec("INSERT INTO devices(name,address,port,transport,snmp_version,location,username,encrypted_password,tls_skip_verify,status) VALUES(?,?,?,?,?,?,?, ?,?,'unknown')",in.Name,in.Address,in.Port,in.Transport,"2c",in.Location,in.Username,encrypted,boolInt(in.TLSSkipVerify))
	if err!=nil { writeError(w,409,"Urządzenie o takim adresie i porcie już istnieje"); return }
	s.audit(r,"device.add",in.Name+" ("+in.Address+")")
	write(w,201,map[string]any{"ok":true})
}

func (s *Server) testDevice(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	var in deviceInput
	if !decode(w,r,&in) { return }
	if in.Port==0 { if in.Transport=="snmp" { in.Port=161 } else if in.Transport=="http" { in.Port=80 } else { in.Port=443 } }
	if in.Address=="" || (in.Transport=="snmp" && in.SNMPVersion!="3" && in.Password=="") || (in.Transport!="snmp" && in.Password=="") { writeError(w,400,"Podaj adres i wymagane hasło lub dane SNMP"); return }
	if in.Transport=="snmp" {
 if in.Port==0{in.Port=161};var secret []byte
 d:=storedDevice{Name:in.Name,Address:in.Address,Port:in.Port,Transport:"snmp",SNMPVersion:in.SNMPVersion}
 if in.SNMPVersion=="3" {
  cfg:=snmpCredentials{Username:in.Username,Level:in.SNMPLevel,AuthProtocol:in.SNMPAuthProtocol,AuthPassword:in.SNMPAuthPassword,PrivProtocol:in.SNMPPrivProtocol,PrivPassword:in.SNMPPrivPassword,ContextName:in.SNMPContextName}
  var e error;secret,e=json.Marshal(cfg);if e!=nil{writeError(w,400,"Nieprawidłowe dane SNMPv3");return};d.SNMPCredentials=cfg
 } else {secret=[]byte(in.Password)}
 d.Password=secret
 data,e:=snmpEndpoint(r.Context(),d,"system/resource");if e!=nil{writeError(w,502,"Test SNMP nieudany: "+e.Error());return}
 write(w,200,map[string]any{"ok":true,"resource":data});return
}
	if in.Username=="" { writeError(w,400,"Podaj login RouterOS"); return }
	if in.Transport=="" { in.Transport="http" }; d:=storedDevice{Name:in.Name,Address:in.Address,Port:in.Port,Transport:in.Transport,Username:in.Username,Password:[]byte(in.Password),TLSSkipVerify:in.TLSSkipVerify}
	data,err:=s.routerGet(r.Context(),d,"system/resource")
	if err!=nil { writeError(w,502,"Test połączenia nieudany: "+err.Error()); return }
	write(w,200,map[string]any{"ok":true,"resource":data})
}

func boolInt(v bool) int { if v { return 1 }; return 0 }

func (s *Server) routerGet(ctx context.Context,d storedDevice, endpoint string) (json.RawMessage,error) {
	if d.Transport=="snmp" { return snmpEndpoint(ctx,d,endpoint) }
	if strings.Contains(endpoint,"..") || strings.HasPrefix(endpoint,"/") { return nil,fmt.Errorf("invalid RouterOS endpoint") }
	scheme:="https"
	if d.Transport=="http" || (d.Transport=="routeros-rest" && d.Port==80) { scheme="http" }
	u:=url.URL{Scheme:scheme,Host:net.JoinHostPort(d.Address,strconv.Itoa(d.Port)),Path:"/rest/"+endpoint}
	req,err:=http.NewRequestWithContext(ctx,http.MethodGet,u.String(),nil); if err!=nil{return nil,err}
	req.SetBasicAuth(d.Username,string(d.Password)); req.Header.Set("Accept","application/json")
	tr:=&http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12,InsecureSkipVerify:d.TLSSkipVerify},ResponseHeaderTimeout:8*time.Second}
	client:=&http.Client{Transport:tr,Timeout:12*time.Second}
	resp,err:=client.Do(req); if err!=nil{return nil,err}; defer resp.Body.Close()
	body,err:=io.ReadAll(io.LimitReader(resp.Body,2<<20)); if err!=nil{return nil,err}
	if resp.StatusCode<200 || resp.StatusCode>=300 { return nil,fmt.Errorf("RouterOS HTTP %d: %s",resp.StatusCode,strings.TrimSpace(string(body))) }
	if len(body)==0 { return json.RawMessage("null"),nil }
	if !json.Valid(body) { return json.RawMessage(strconv.Quote(string(body))),nil }
	return json.RawMessage(body),nil
}

func (s *Server) deleteDevice(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	id:=r.PathValue("id")
	d,err:=s.readDevice(id); if err!=nil { writeError(w,404,"Urządzenie nie istnieje"); return }
	if _,err=s.db.Exec("DELETE FROM devices WHERE id=?",id); err!=nil { writeError(w,500,"Nie udało się usunąć urządzenia"); return }
	s.audit(r,"device.delete",d.Name)
	write(w,200,map[string]any{"ok":true})
}

func (s *Server) deviceResource(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	d,err:=s.readDevice(r.PathValue("id")); if err!=nil { writeError(w,404,"Urządzenie nie istnieje"); return }
	data,err:=s.routerGet(r.Context(),d,"system/resource"); if err!=nil { _,_=s.db.Exec("UPDATE devices SET status='offline' WHERE id=?",d.ID); writeError(w,502,err.Error()); return }
	var fields []map[string]any
	if json.Unmarshal(data,&fields)==nil && len(fields)>0 {
		_,_=s.db.Exec("UPDATE devices SET status='online',last_seen=CURRENT_TIMESTAMP,model=?,routeros_version=? WHERE id=?",fmt.Sprint(fields[0]["board-name"]),fmt.Sprint(fields[0]["version"]),d.ID)
	} else {
		_,_=s.db.Exec("UPDATE devices SET status='online',last_seen=CURRENT_TIMESTAMP WHERE id=?",d.ID)
	}
	health,_:=s.routerGet(r.Context(),d,"system/health")
	var resourceRows []map[string]any; _=json.Unmarshal(data,&resourceRows)
	if len(resourceRows)>0 && d.Transport!="snmp" {
		x:=resourceRows[0]; cpu,_:=strconv.Atoi(fmt.Sprint(x["cpu-load"])); free,_:=strconv.ParseInt(fmt.Sprint(x["free-memory"]),10,64); total,_:=strconv.ParseInt(fmt.Sprint(x["total-memory"]),10,64)
		var temp any
		var healthRows []map[string]any; _=json.Unmarshal(health,&healthRows)
		for _,row:=range healthRows { key:=strings.ToLower(fmt.Sprint(row["name"])); if key=="temperature" || key=="cpu-temperature" { if n,e:=strconv.ParseFloat(fmt.Sprint(row["value"]),64); e==nil { temp=n; break } } }
		_,_=s.db.Exec("INSERT INTO monitoring_samples(device_id,cpu_load,free_memory,total_memory,temperature_c) VALUES(?,?,?,?,?)",d.ID,cpu,free,total,temp)
		_,_=s.db.Exec("DELETE FROM monitoring_samples WHERE device_id=? AND id NOT IN (SELECT id FROM monitoring_samples WHERE device_id=? ORDER BY sampled_at DESC,id DESC LIMIT 120)",d.ID,d.ID)
	}
	write(w,200,map[string]any{"resource":data,"health":health})
}

func (s *Server) deviceHistory(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	d,err:=s.readDevice(r.PathValue("id")); if err!=nil { writeError(w,404,"Urządzenie nie istnieje"); return }
	rows,err:=s.db.Query("SELECT sampled_at,cpu_load,free_memory,total_memory,temperature_c FROM monitoring_samples WHERE device_id=? ORDER BY sampled_at DESC,id DESC LIMIT 30",d.ID)
	if err!=nil { writeError(w,500,"Nie można odczytać historii pomiarów"); return }; defer rows.Close()
	items:=[]map[string]any{}
	for rows.Next(){ var at string; var cpu,free,total sql.NullInt64; var temp sql.NullFloat64
		if rows.Scan(&at,&cpu,&free,&total,&temp)==nil { items=append(items,map[string]any{"sampled_at":at,"cpu_load":nullInt(cpu),"free_memory":nullInt(free),"total_memory":nullInt(total),"temperature_c":nullFloat(temp)}) }
	}
	for i,j:=0,len(items)-1;i<j;i,j=i+1,j-1 { items[i],items[j]=items[j],items[i] }
	write(w,200,map[string]any{"items":items})
}
func nullInt(v sql.NullInt64) any { if v.Valid { return v.Int64 }; return nil }
func nullFloat(v sql.NullFloat64) any { if v.Valid { return v.Float64 }; return nil }

func (s *Server) deviceInterfaces(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	d,err:=s.readDevice(r.PathValue("id")); if err!=nil { writeError(w,404,"Urządzenie nie istnieje"); return }
	data,err:=s.routerGet(r.Context(),d,"interface"); if err!=nil { writeError(w,502,err.Error()); return }
	write(w,200,map[string]any{"items":data})
}

func (s *Server) deviceCommand(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	var in struct{ Command string `json:"command"` }
	if !decode(w,r,&in) { return }
	allowed:=map[string]string{
		"/system resource print":"system/resource",
		"/system health print":"system/health",
		"/interface print":"interface",
		"/ip address print":"ip/address",
		"/ip route print":"ip/route",
		"/ip firewall filter print":"ip/firewall/filter",
		"/interface bridge print":"interface/bridge",
		"/interface vlan print":"interface/vlan",
		"/log print":"log",
	}
	endpoint,ok:=allowed[strings.TrimSpace(in.Command)]
	if !ok { writeError(w,400,"Dozwolone są wyłącznie komendy odczytowe z listy szablonów"); return }
	d,err:=s.readDevice(r.PathValue("id")); if err!=nil { writeError(w,404,"Urządzenie nie istnieje"); return }
	data,err:=s.routerGet(r.Context(),d,endpoint); if err!=nil { writeError(w,502,err.Error()); return }
	s.audit(r,"device.command",d.Name+": "+in.Command)
	write(w,200,map[string]any{"command":in.Command,"output":data})
}

func (s *Server) createBackup(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	d,err:=s.readDevice(r.PathValue("id")); if err!=nil { writeError(w,404,"Urządzenie nie istnieje"); return }
	data,err:=s.routerExecute(r.Context(),d,"/export"); if err!=nil { writeError(w,502,"Eksport konfiguracji nieudany: "+err.Error()); return }
	dir:=filepath.Join(s.dataDir,"backups"); if err=os.MkdirAll(dir,0700); err!=nil { writeError(w,500,"Nie można utworzyć katalogu backupów"); return }
	name:=fmt.Sprintf("%d-%s-%s.rsc",d.ID,time.Now().Format("20060102-150405"),safeName(d.Name))
	var exportText string
	if json.Unmarshal(data,&exportText)==nil { data=[]byte(exportText) } else {
		var result map[string]any
		if json.Unmarshal(data,&result)==nil {
			if ret,ok:=result["ret"].(string); ok { data=[]byte(ret) }
		}
	}
	if err=os.WriteFile(filepath.Join(dir,name),data,0600); err!=nil { writeError(w,500,"Nie można zapisać backupu"); return }
	s.audit(r,"backup.create",d.Name+" → "+name)
	write(w,201,map[string]any{"ok":true,"filename":name})
}

func safeName(s string) string { s=strings.ToLower(s); var b strings.Builder; for _,r:=range s { if r>='a'&&r<='z'||r>='0'&&r<='9'||r=='-'||r=='_' { b.WriteRune(r) } else if r==' ' { b.WriteByte('-') } }; if b.Len()==0{return "device"}; return b.String() }

func (s *Server) downloadBackup(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	name:=r.PathValue("filename")
	if name=="" || filepath.Base(name)!=name || strings.Contains(name,"..") { writeError(w,400,"Nieprawidłowa nazwa pliku"); return }
	path:=filepath.Join(s.dataDir,"backups",name)
	data,err:=os.ReadFile(path); if err!=nil { http.NotFound(w,r); return }
	w.Header().Set("Content-Type","application/octet-stream")
	w.Header().Set("Content-Disposition",fmt.Sprintf("attachment; filename=%q",name))
	w.Header().Set("X-Content-Type-Options","nosniff")
	w.WriteHeader(http.StatusOK); _,_=w.Write(data)
}

func (s *Server) listBackups(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	dir:=filepath.Join(s.dataDir,"backups"); entries,_:=os.ReadDir(dir); items:=[]map[string]any{}
	for _,e:=range entries { if e.IsDir() {continue}; info,err:=e.Info(); if err==nil {items=append(items,map[string]any{"filename":e.Name(),"size":info.Size(),"modified_at":info.ModTime()})} }
	write(w,200,map[string]any{"items":items})
}

func (s *Server) audit(r *http.Request,action,details string) {
	user,_:=s.sessionUser(r)
	_,_=s.db.Exec("INSERT INTO audit_events(username,action,details) VALUES(?,?,?)",user,action,details)
}

func (s *Server) listLogs(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	rows,err:=s.db.Query("SELECT id,username,action,details,created_at FROM audit_events ORDER BY id DESC LIMIT 300")
	if err!=nil {writeError(w,500,"database error");return}; defer rows.Close()
	type item struct{ID int `json:"id"`;Username string `json:"username"`;Action string `json:"action"`;Details string `json:"details"`;CreatedAt string `json:"created_at"`}
	items:=[]item{};for rows.Next(){var x item;if rows.Scan(&x.ID,&x.Username,&x.Action,&x.Details,&x.CreatedAt)==nil{items=append(items,x)}}
	write(w,200,map[string]any{"items":items})
}

func (s *Server) routerExecute(ctx context.Context,d storedDevice,command string) (json.RawMessage,error) {
	payload,err:=json.Marshal(map[string]string{"script":command}); if err!=nil{return nil,err}
	scheme:="https"; if d.Transport=="http" || (d.Transport=="routeros-rest" && d.Port==80) { scheme="http" }; u:=url.URL{Scheme:scheme,Host:net.JoinHostPort(d.Address,strconv.Itoa(d.Port)),Path:"/rest/execute"}
	req,err:=http.NewRequestWithContext(ctx,http.MethodPost,u.String(),bytes.NewReader(payload)); if err!=nil{return nil,err}
	req.SetBasicAuth(d.Username,string(d.Password)); req.Header.Set("Content-Type","application/json"); req.Header.Set("Accept","application/json")
	tr:=&http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12,InsecureSkipVerify:d.TLSSkipVerify},ResponseHeaderTimeout:8*time.Second}
	client:=&http.Client{Transport:tr,Timeout:15*time.Second}
	resp,err:=client.Do(req); if err!=nil{return nil,err}; defer resp.Body.Close()
	body,err:=io.ReadAll(io.LimitReader(resp.Body,2<<20)); if err!=nil{return nil,err}
	if resp.StatusCode<200||resp.StatusCode>=300{return nil,fmt.Errorf("RouterOS HTTP %d: %s",resp.StatusCode,strings.TrimSpace(string(body)))}
	if !json.Valid(body){return json.RawMessage(strconv.Quote(string(body))),nil}
	return json.RawMessage(body),nil
}

func (s *Server) deviceSecurity(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok {writeError(w,401,"authentication required");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	services,serr:=s.routerGet(r.Context(),d,"ip/service")
	firewall,ferr:=s.routerGet(r.Context(),d,"ip/firewall/filter")
	if serr!=nil&&ferr!=nil{writeError(w,502,"Nie udało się odczytać usług ani firewalla: "+serr.Error());return}
	findings:=[]map[string]string{}
	var svc []map[string]any
	if json.Unmarshal(services,&svc)==nil{
		for _,x:=range svc{
			name:=fmt.Sprint(x["name"]); disabled:=fmt.Sprint(x["disabled"])=="true"
			if (name=="telnet"||name=="ftp"||name=="www")&&!disabled{findings=append(findings,map[string]string{"severity":"high","title":"Aktywna usługa "+name,"detail":"Usługa "+name+" nie jest szyfrowana. Wyłącz ją lub ogranicz dostęp do sieci zarządzającej."})}
		}
	}
	var rules []map[string]any
	if json.Unmarshal(firewall,&rules)==nil&&len(rules)==0{findings=append(findings,map[string]string{"severity":"medium","title":"Brak reguł firewall filter","detail":"RouterOS nie zwrócił żadnych reguł w chain filter. Sprawdź politykę ochrony routera."})}
	write(w,200,map[string]any{"services":services,"firewall":firewall,"findings":findings,"services_error":errorText(serr),"firewall_error":errorText(ferr)})
}

func errorText(err error) string { if err==nil{return ""};return err.Error() }

func (s *Server) checkUpdates(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	d,err:=s.readDevice(r.PathValue("id"))
	if err!=nil { writeError(w,404,"Urządzenie nie istnieje"); return }
	if d.Transport=="snmp" { writeError(w,400,"Sprawdzanie aktualizacji wymaga połączenia RouterOS REST API; SNMP umożliwia wyłącznie odczyt."); return }

	// Read the installed version directly instead of trusting a possibly stale fleet cache.
	current:=d.Version
	if resource,e:=s.routerGet(r.Context(),d,"system/resource"); e==nil {
		var rows []map[string]any
		if json.Unmarshal(resource,&rows)==nil && len(rows)>0 {
			if v:=fmt.Sprint(rows[0]["version"]); v!="" && v!="<nil>" { current=v }
		}
	}
	// RouterOS REST exposes check-for-updates as a POST command endpoint.
	out,err:=s.routerWrite(r.Context(),d,http.MethodPost,"system/package/update/check-for-updates",map[string]string{})
	if err!=nil { writeError(w,502,"Nie udało się sprawdzić aktualizacji RouterOS: "+err.Error()); return }

	var records []map[string]any
	if err=json.Unmarshal(out,&records); err!=nil {
		var single map[string]any
		if json.Unmarshal(out,&single)==nil { records=[]map[string]any{single} }
	}
	last:=map[string]any{}
	for _,record:=range records { if len(record)>0 { last=record } }
	latest:=firstNonEmpty(last,"latest-version","latest-version-number")
	status:=firstNonEmpty(last,"status","message")
	channel:=firstNonEmpty(last,"channel")
	available:=latest!="" && current!="" && latest!=current
	if status=="" {
		if available { status="Dostępna jest nowsza wersja RouterOS." } else if latest!="" && current!="" { status="System jest aktualny." } else { status="RouterOS nie zwrócił pełnego wyniku sprawdzania aktualizacji." }
	}
	s.audit(r,"device.update.check",d.Name+" · "+status)
	write(w,200,map[string]any{"current_version":current,"latest_version":latest,"channel":channel,"status":status,"available":available,"raw":out})
}

func firstNonEmpty(values map[string]any, keys ...string) string {
	for _,key:=range keys {
		if value,ok:=values[key]; ok && value!=nil {
			text:=strings.TrimSpace(fmt.Sprint(value))
			if text!="" && text!="<nil>" { return text }
		}
	}
	return ""
}

func (s *Server) installUpdates(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	d,err:=s.readDevice(r.PathValue("id"))
	if err!=nil { writeError(w,404,"Urządzenie nie istnieje"); return }
	if d.Transport=="snmp" { writeError(w,400,"Instalacja aktualizacji wymaga połączenia RouterOS REST API."); return }
	out,err:=s.routerWrite(r.Context(),d,http.MethodPost,"system/package/update/install",map[string]string{})
	if err!=nil { writeError(w,502,"Nie udało się uruchomić aktualizacji RouterOS: "+err.Error()); return }
	s.audit(r,"device.update.install",d.Name+" — polecenie instalacji wysłane")
	write(w,202,map[string]any{"accepted":true,"result":out})
}

func (s *Server) routerWrite(ctx context.Context,d storedDevice,method,endpoint string,payload any) (json.RawMessage,error) {
	if strings.Contains(endpoint,"..")||strings.HasPrefix(endpoint,"/"){return nil,fmt.Errorf("invalid RouterOS endpoint")}
	var body io.Reader
	if payload!=nil {b,err:=json.Marshal(payload);if err!=nil{return nil,err};body=bytes.NewReader(b)}
	scheme:="https"; if d.Transport=="http" || (d.Transport=="routeros-rest" && d.Port==80) { scheme="http" }; u:=url.URL{Scheme:scheme,Host:net.JoinHostPort(d.Address,strconv.Itoa(d.Port)),Path:"/rest/"+endpoint}
	req,err:=http.NewRequestWithContext(ctx,method,u.String(),body);if err!=nil{return nil,err}
	req.SetBasicAuth(d.Username,string(d.Password));req.Header.Set("Accept","application/json")
	if payload!=nil{req.Header.Set("Content-Type","application/json")}
	tr:=&http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12,InsecureSkipVerify:d.TLSSkipVerify},ResponseHeaderTimeout:8*time.Second}
	client:=&http.Client{Transport:tr,Timeout:15*time.Second}
	resp,err:=client.Do(req);if err!=nil{return nil,err};defer resp.Body.Close()
	data,err:=io.ReadAll(io.LimitReader(resp.Body,2<<20));if err!=nil{return nil,err}
	if resp.StatusCode<200||resp.StatusCode>=300{return nil,fmt.Errorf("RouterOS HTTP %d: %s",resp.StatusCode,strings.TrimSpace(string(data)))}
	if len(data)==0{return json.RawMessage("null"),nil};if !json.Valid(data){return json.RawMessage(strconv.Quote(string(data))),nil};return json.RawMessage(data),nil
}


func validRouterName(v string) bool { v=strings.TrimSpace(v); return v!="" && len(v)<=64 && !strings.ContainsAny(v,"/?#") }

func (s *Server) addVLAN(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return}
	var in struct{Name string `json:"name"`;VLANID int `json:"vlan_id"`;Interface string `json:"interface"`}
	if !decode(w,r,&in){return};in.Name=strings.TrimSpace(in.Name);in.Interface=strings.TrimSpace(in.Interface)
	if !validRouterName(in.Name)||!validRouterName(in.Interface)||in.VLANID<1||in.VLANID>4094{writeError(w,400,"Podaj poprawną nazwę, interfejs nadrzędny i VLAN ID (1–4094).");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerWrite(r.Context(),d,http.MethodPut,"interface/vlan",map[string]string{"name":in.Name,"vlan-id":strconv.Itoa(in.VLANID),"interface":in.Interface})
	if err!=nil{writeError(w,502,"Nie udało się utworzyć VLAN: "+err.Error());return}
	s.audit(r,"network.vlan.add",d.Name+" · "+in.Name+" · VLAN "+strconv.Itoa(in.VLANID));write(w,201,map[string]any{"ok":true,"result":out})
}
func (s *Server) deleteVLAN(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return};id:=r.PathValue("recordID")
	if id==""||strings.ContainsAny(id,"/?#"){writeError(w,400,"Nieprawidłowe ID VLAN.");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerWrite(r.Context(),d,http.MethodDelete,"interface/vlan/"+url.PathEscape(id),nil);if err!=nil{writeError(w,502,"Nie udało się usunąć VLAN: "+err.Error());return}
	s.audit(r,"network.vlan.delete",d.Name+" · "+id);write(w,200,map[string]any{"ok":true,"result":out})
}
func (s *Server) addBridge(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return}
	var in struct{Name string `json:"name"`;Protocol string `json:"protocol"`};if !decode(w,r,&in){return}
	in.Name=strings.TrimSpace(in.Name);if !validRouterName(in.Name){writeError(w,400,"Podaj poprawną nazwę bridge.");return}
	if in.Protocol==""{in.Protocol="rstp"};if in.Protocol!="none"&&in.Protocol!="stp"&&in.Protocol!="rstp"&&in.Protocol!="mstp"{writeError(w,400,"Nieprawidłowy protokół bridge.");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerWrite(r.Context(),d,http.MethodPut,"interface/bridge",map[string]string{"name":in.Name,"protocol-mode":in.Protocol});if err!=nil{writeError(w,502,"Nie udało się utworzyć bridge: "+err.Error());return}
	s.audit(r,"network.bridge.add",d.Name+" · "+in.Name);write(w,201,map[string]any{"ok":true,"result":out})
}
func (s *Server) deleteBridge(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return};id:=r.PathValue("recordID")
	if id==""||strings.ContainsAny(id,"/?#"){writeError(w,400,"Nieprawidłowe ID bridge.");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerWrite(r.Context(),d,http.MethodDelete,"interface/bridge/"+url.PathEscape(id),nil);if err!=nil{writeError(w,502,"Nie udało się usunąć bridge: "+err.Error());return}
	s.audit(r,"network.bridge.delete",d.Name+" · "+id);write(w,200,map[string]any{"ok":true,"result":out})
}
func (s *Server) addBridgePort(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return}
	var in struct{Bridge string `json:"bridge"`;Interface string `json:"interface"`};if !decode(w,r,&in){return}
	in.Bridge=strings.TrimSpace(in.Bridge);in.Interface=strings.TrimSpace(in.Interface)
	if !validRouterName(in.Bridge)||!validRouterName(in.Interface){writeError(w,400,"Podaj nazwę bridge i interfejsu.");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerWrite(r.Context(),d,http.MethodPut,"interface/bridge/port",map[string]string{"bridge":in.Bridge,"interface":in.Interface});if err!=nil{writeError(w,502,"Nie udało się dodać portu do bridge: "+err.Error());return}
	s.audit(r,"network.bridge.port.add",d.Name+" · "+in.Bridge+" · "+in.Interface);write(w,201,map[string]any{"ok":true,"result":out})
}
func (s *Server) deleteBridgePort(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return};id:=r.PathValue("recordID")
	if id==""||strings.ContainsAny(id,"/?#"){writeError(w,400,"Nieprawidłowe ID portu bridge.");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerWrite(r.Context(),d,http.MethodDelete,"interface/bridge/port/"+url.PathEscape(id),nil);if err!=nil{writeError(w,502,"Nie udało się usunąć portu bridge: "+err.Error());return}
	s.audit(r,"network.bridge.port.delete",d.Name+" · "+id);write(w,200,map[string]any{"ok":true,"result":out})
}

func (s *Server) deviceNetwork(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	endpoints:=[]string{"interface/vlan","interface/bridge/vlan","interface/bridge/port","interface/bridge","ip/address","ip/route","ip/arp","ip/dhcp-server/lease","ppp/active","ip/ipsec/active-peers","interface/wireguard/peers","ip/service","ip/neighbor","log"}
	out:=map[string]json.RawMessage{}
	for _,ep:=range endpoints{v,e:=s.routerGet(r.Context(),d,ep);if e!=nil{out[ep]=json.RawMessage("null")}else{out[ep]=v}}
	write(w,200,map[string]any{"items":out})
}

func (s *Server) deviceFirewall(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out:=map[string]json.RawMessage{}
	for _,table:=range []string{"filter","nat","mangle","address-list","connection"}{v,e:=s.routerGet(r.Context(),d,"ip/firewall/"+table);if e!=nil{out[table]=json.RawMessage("null")}else{out[table]=v}}
	write(w,200,map[string]any{"items":out})
}

func (s *Server) addFirewallRule(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return}
	var in struct{Table string `json:"table"`;Chain string `json:"chain"`;Action string `json:"action"`;Protocol string `json:"protocol"`;DstPort string `json:"dst_port"`;SrcAddressList string `json:"src_address_list"`;InInterfaceList string `json:"in_interface_list"`;Comment string `json:"comment"`}
	if !decode(w,r,&in){return}
	chains:=map[string]map[string]bool{"filter":{"input":true,"forward":true,"output":true},"nat":{"srcnat":true,"dstnat":true},"mangle":{"prerouting":true,"input":true,"forward":true,"output":true,"postrouting":true}}
	actions:=map[string]map[string]bool{"filter":{"accept":true,"drop":true,"reject":true,"fasttrack-connection":true,"jump":true,"log":true},"nat":{"masquerade":true,"src-nat":true,"dst-nat":true,"redirect":true,"netmap":true},"mangle":{"mark-connection":true,"mark-routing":true,"mark-packet":true,"change-mss":true,"change-dscp":true}}
	if !chains[in.Table][in.Chain]||!actions[in.Table][in.Action]{writeError(w,400,"Nieprawidłowa tabela, chain lub action");return}
	body:=map[string]string{"chain":in.Chain,"action":in.Action}
	if in.Protocol!=""{if in.Protocol!="tcp"&&in.Protocol!="udp"&&in.Protocol!="icmp"{writeError(w,400,"Nieprawidłowy protokół");return};body["protocol"]=in.Protocol}
	if in.DstPort!=""{if in.Protocol!="tcp"&&in.Protocol!="udp"{writeError(w,400,"Port docelowy wymaga TCP lub UDP");return};body["dst-port"]=in.DstPort}
	if in.SrcAddressList!=""{body["src-address-list"]=in.SrcAddressList}
	if in.InInterfaceList!=""{body["in-interface-list"]=in.InInterfaceList}
	if in.Comment!=""{body["comment"]=in.Comment}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerWrite(r.Context(),d,http.MethodPost,"ip/firewall/"+in.Table,body)
	if err!=nil{writeError(w,502,"Nie udało się dodać reguły: "+err.Error());return}
	s.audit(r,"firewall.add",d.Name+" · "+in.Table+" · "+in.Chain+" "+in.Action)
	write(w,201,map[string]any{"ok":true,"result":out})
}

func (s *Server) deleteFirewallRule(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return}
	table:=r.PathValue("table");if table!="filter"&&table!="nat"&&table!="mangle"{writeError(w,400,"Nieprawidłowa tabela");return}
	ruleID:=r.PathValue("ruleID");if ruleID==""||strings.ContainsAny(ruleID,"/?#"){writeError(w,400,"Nieprawidłowe ID reguły");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerWrite(r.Context(),d,http.MethodDelete,"ip/firewall/"+table+"/"+url.PathEscape(ruleID),nil)
	if err!=nil{writeError(w,502,"Nie udało się usunąć reguły: "+err.Error());return}
	s.audit(r,"firewall.delete",d.Name+" · "+table+" · "+ruleID)
	write(w,200,map[string]any{"ok":true,"result":out})
}

func (s *Server) toggleInterface(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return}
	var in struct{ID string `json:"id"`;Disabled bool `json:"disabled"`}
	if !decode(w,r,&in){return}
	if in.ID==""||strings.ContainsAny(in.ID,"/?#"){writeError(w,400,"Nieprawidłowe ID interfejsu");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerWrite(r.Context(),d,http.MethodPut,"interface/"+url.PathEscape(in.ID),map[string]string{"disabled":strconv.FormatBool(in.Disabled)})
	if err!=nil{writeError(w,502,"Nie udało się zmienić stanu interfejsu: "+err.Error());return}
	s.audit(r,"interface.toggle",d.Name+" · "+in.ID+" · disabled="+strconv.FormatBool(in.Disabled))
	write(w,200,map[string]any{"ok":true,"result":out})
}

func (s *Server) restartDevice(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r);!ok{writeError(w,401,"authentication required");return}
	d,err:=s.readDevice(r.PathValue("id"));if err!=nil{writeError(w,404,"Urządzenie nie istnieje");return}
	out,err:=s.routerExecute(r.Context(),d,"/system/reboot")
	if err!=nil{writeError(w,502,"Nie udało się wysłać polecenia restartu: "+err.Error());return}
	s.audit(r,"device.reboot",d.Name+" — restart zlecony")
	write(w,202,map[string]any{"accepted":true,"result":out})
}
