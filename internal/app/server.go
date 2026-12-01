package app

import (
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type Server struct {
	db *sql.DB
	web http.Handler
	mu sync.Mutex
	sessions map[string]string
	key []byte
	dataDir string
}

func New(db *sql.DB, webFS embed.FS, options ...any) http.Handler {
	sub, err := fs.Sub(webFS, "web")
	if err != nil { panic(err) }
	key := []byte(nil)
	dataDir := "./data"
	for _, option := range options {
		switch v := option.(type) {
		case []byte: key = v
		case string: dataDir = v
		}
	}
	s := &Server{db: db, web: http.FileServer(http.FS(sub)), sessions: make(map[string]string), key: key, dataDir: dataDir}
	go s.monitorLoop()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/setup/status", s.setupStatus)
	mux.HandleFunc("POST /api/setup/complete", s.setupComplete)
	mux.HandleFunc("POST /api/auth/login", s.login)
	mux.HandleFunc("POST /api/auth/logout", s.logout)
	mux.HandleFunc("GET /api/dashboard", s.dashboard)
	mux.HandleFunc("GET /api/devices", s.devices)
	mux.HandleFunc("POST /api/scan-network", s.scanNetwork)
	mux.HandleFunc("POST /api/devices", s.addDevice)
	mux.HandleFunc("POST /api/devices/test", s.testDevice)
	mux.HandleFunc("DELETE /api/devices/{id}", s.deleteDevice)
	mux.HandleFunc("GET /api/devices/{id}/resource", s.deviceResource)
	mux.HandleFunc("GET /api/devices/{id}/history", s.deviceHistory)
	mux.HandleFunc("GET /api/devices/{id}/interfaces", s.deviceInterfaces)
	mux.HandleFunc("GET /api/devices/{id}/security", s.deviceSecurity)
	mux.HandleFunc("GET /api/devices/{id}/network", s.deviceNetwork)
	mux.HandleFunc("GET /api/devices/{id}/firewall", s.deviceFirewall)
	mux.HandleFunc("POST /api/devices/{id}/firewall", s.addFirewallRule)
	mux.HandleFunc("DELETE /api/devices/{id}/firewall/{table}/{ruleID}", s.deleteFirewallRule)
	mux.HandleFunc("POST /api/devices/{id}/interfaces/toggle", s.toggleInterface)
	mux.HandleFunc("POST /api/devices/{id}/vlan", s.addVLAN)
	mux.HandleFunc("DELETE /api/devices/{id}/vlan/{recordID}", s.deleteVLAN)
	mux.HandleFunc("POST /api/devices/{id}/bridge", s.addBridge)
	mux.HandleFunc("DELETE /api/devices/{id}/bridge/{recordID}", s.deleteBridge)
	mux.HandleFunc("POST /api/devices/{id}/bridge/port", s.addBridgePort)
	mux.HandleFunc("DELETE /api/devices/{id}/bridge/port/{recordID}", s.deleteBridgePort)
	mux.HandleFunc("POST /api/devices/{id}/update/check", s.checkUpdates)
	mux.HandleFunc("POST /api/devices/{id}/update/install", s.installUpdates)
	mux.HandleFunc("POST /api/devices/{id}/restart", s.restartDevice)
	mux.HandleFunc("POST /api/devices/{id}/command", s.deviceCommand)
	mux.HandleFunc("POST /api/devices/{id}/backup", s.createBackup)
	mux.HandleFunc("GET /api/backups", s.listBackups)
	mux.HandleFunc("GET /api/backups/{filename}", s.downloadBackup)
	mux.HandleFunc("GET /api/logs", s.listLogs)
	mux.HandleFunc("/", s.static)
	return securityHeaders(mux)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if err := s.db.Ping(); err != nil { write(w, 503, map[string]any{"status":"degraded"}); return }
	write(w, 200, map[string]any{"status":"ok","application":"MikroTik Central"})
}

func (s *Server) setupStatus(w http.ResponseWriter, r *http.Request) {
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&count); err != nil { writeError(w,500,"database error"); return }
	write(w,200,map[string]any{"setup_required":count==0})
}

type setupRequest struct { Username string `json:"username"`; Password string `json:"password"`; Confirm string `json:"confirm_password"` }

func (s *Server) setupComplete(w http.ResponseWriter, r *http.Request) {
	var in setupRequest
	if !decode(w,r,&in) { return }
	in.Username = strings.TrimSpace(in.Username)
	if len(in.Username)<3 || len(in.Username)>64 { writeError(w,400,"Login musi mieć od 3 do 64 znaków"); return }
	if len(in.Password)<8 { writeError(w,400,"Hasło musi mieć co najmniej 8 znaków"); return }
	if in.Password!=in.Confirm { writeError(w,400,"Hasła nie są identyczne"); return }
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password),bcrypt.DefaultCost)
	if err != nil { writeError(w,500,"Nie udało się zabezpieczyć hasła"); return }
	tx,err:=s.db.Begin()
	if err!=nil { writeError(w,500,"database error"); return }
	defer tx.Rollback()
	var count int
	if err=tx.QueryRow("SELECT COUNT(*) FROM users").Scan(&count); err!=nil { writeError(w,500,"database error"); return }
	if count>0 { writeError(w,409,"Konfiguracja początkowa została już wykonana"); return }
	if _,err=tx.Exec("INSERT INTO users(username,password_hash,role) VALUES(?,?, 'admin')",in.Username,string(hash)); err!=nil { writeError(w,500,"Nie udało się utworzyć administratora"); return }
	_,_ = tx.Exec("INSERT OR REPLACE INTO settings(key,value) VALUES('setup_completed','true')")
	if err=tx.Commit(); err!=nil { writeError(w,500,"Nie udało się zapisać konfiguracji"); return }
	s.createSession(w,in.Username,r.TLS!=nil)
	write(w,201,map[string]any{"ok":true,"username":in.Username})
}

type loginRequest struct { Username string `json:"username"`; Password string `json:"password"` }

func (s *Server) login(w http.ResponseWriter,r *http.Request) {
	var in loginRequest
	if !decode(w,r,&in) { return }
	var hash string
	err:=s.db.QueryRow("SELECT password_hash FROM users WHERE username=?",strings.TrimSpace(in.Username)).Scan(&hash)
	if err!=nil || bcrypt.CompareHashAndPassword([]byte(hash),[]byte(in.Password))!=nil { writeError(w,401,"Nieprawidłowy login lub hasło"); return }
	s.createSession(w,in.Username,r.TLS!=nil)
	write(w,200,map[string]any{"ok":true,"username":in.Username})
}

func (s *Server) logout(w http.ResponseWriter,r *http.Request) {
	if c,err:=r.Cookie("mc_session"); err==nil { s.mu.Lock(); delete(s.sessions,c.Value); s.mu.Unlock() }
	http.SetCookie(w,&http.Cookie{Name:"mc_session",Value:"",Path:"/",HttpOnly:true,Secure:r.TLS!=nil,SameSite:http.SameSiteStrictMode,MaxAge:-1})
	write(w,200,map[string]any{"ok":true})
}

func (s *Server) dashboard(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	var devices,online int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM devices").Scan(&devices)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM devices WHERE status='online'").Scan(&online)
	write(w,200,map[string]any{"devices_total":devices,"devices_online":online,"devices_offline":devices-online,"system":"MikroTik Central"})
}

func (s *Server) devices(w http.ResponseWriter,r *http.Request) {
	if _,ok:=s.sessionUser(r); !ok { writeError(w,401,"authentication required"); return }
	rows,err:=s.db.Query("SELECT id,name,address,port,transport,location,model,routeros_version,status,last_seen FROM devices ORDER BY name")
	if err!=nil { writeError(w,500,"database error"); return }
	defer rows.Close()
	type device struct { ID int `json:"id"`; Name string `json:"name"`; Address string `json:"address"`; Port int `json:"port"`; Transport string `json:"transport"`; Location string `json:"location"`; Model string `json:"model"`; Version string `json:"routeros_version"`; Status string `json:"status"`; LastSeen *string `json:"last_seen"` }
	list:=[]device{}
	for rows.Next(){ var d device; if rows.Scan(&d.ID,&d.Name,&d.Address,&d.Port,&d.Transport,&d.Location,&d.Model,&d.Version,&d.Status,&d.LastSeen)==nil { list=append(list,d) } }
	write(w,200,map[string]any{"items":list})
}

func (s *Server) static(w http.ResponseWriter,r *http.Request) {
	if strings.HasPrefix(r.URL.Path,"/api/") { http.NotFound(w,r); return }
	// Serve the directory root as-is. http.FileServer automatically serves
	// index.html for directories; rewriting "/" to "/index.html" causes
	// FileServer to redirect back to "./", creating a redirect loop.
	s.web.ServeHTTP(w,r)
}

func (s *Server) createSession(w http.ResponseWriter,username string,secure bool) {
	token:=randomToken()
	s.mu.Lock(); s.sessions[token]=username; s.mu.Unlock()
	http.SetCookie(w,&http.Cookie{Name:"mc_session",Value:token,Path:"/",HttpOnly:true,Secure:secure,SameSite:http.SameSiteStrictMode,Expires:time.Now().Add(12*time.Hour),MaxAge:43200})
}

func (s *Server) sessionUser(r *http.Request)(string,bool){
	c,err:=r.Cookie("mc_session"); if err!=nil{return "",false}
	s.mu.Lock(); defer s.mu.Unlock(); u,ok:=s.sessions[c.Value]; return u,ok
}

func decode(w http.ResponseWriter,r *http.Request,v any)bool {
	r.Body=http.MaxBytesReader(w,r.Body,1<<20)
	if err:=json.NewDecoder(r.Body).Decode(v); err!=nil { writeError(w,400,"Nieprawidłowe dane JSON"); return false }; return true
}
func write(w http.ResponseWriter,status int,v any){w.Header().Set("Content-Type","application/json; charset=utf-8");w.WriteHeader(status);_ = json.NewEncoder(w).Encode(v)}
func writeError(w http.ResponseWriter,status int,msg string){write(w,status,map[string]string{"error":msg})}
func securityHeaders(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("X-Content-Type-Options","nosniff");w.Header().Set("X-Frame-Options","DENY");w.Header().Set("Referrer-Policy","strict-origin-when-cross-origin");w.Header().Set("Content-Security-Policy","default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");next.ServeHTTP(w,r)})}
var _ = errors.New
