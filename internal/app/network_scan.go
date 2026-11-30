package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sort"
	"strings"
	"sync"
	"time"
)

type networkScanRequest struct {
	CIDR string `json:"cidr"`
	Ports string `json:"ports"`
	TimeoutMS int `json:"timeout_ms"`
	Workers int `json:"workers"`
	Username string `json:"username"`
	Password string `json:"password"`
	TLSSkipVerify bool `json:"tls_skip_verify"`
	SNMPCommunity string `json:"snmp_community"`
	SNMPVersion string `json:"snmp_version"`
	SNMPPort int `json:"snmp_port"`
}

type networkScanResult struct {
	IP string `json:"ip"`
	Identity string `json:"identity"`
	Model string `json:"model"`
	RouterOS string `json:"routeros"`
	SSH bool `json:"ssh"`
	REST string `json:"rest"`
	RESTPort int `json:"rest_port"`
	Method string `json:"method"`
	LastSeen string `json:"last_seen"`
	FoundBy string `json:"found_by"`
	Status string `json:"status"`
	OpenPorts []int `json:"open_ports"`
}

func (s *Server) scanNetwork(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.sessionUser(r); !ok { writeError(w, 401, "authentication required"); return }
	var in networkScanRequest
	if !decode(w, r, &in) { return }
	prefix, err := netip.ParsePrefix(strings.TrimSpace(in.CIDR))
	if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() {
		writeError(w, 400, "Podaj poprawną prywatną sieć IPv4 w formacie CIDR, np. 192.168.1.0/24")
		return
	}
	prefix = prefix.Masked()
	if prefix.Bits() < 16 { writeError(w, 400, "Zakres skanowania nie może być większy niż sieć /16"); return }
	hostCount := 1 << uint(32-prefix.Bits())
	if prefix.Bits() <= 30 { hostCount -= 2 }
	if hostCount < 1 || hostCount > 1024 { writeError(w, 400, "Zakres musi zawierać maksymalnie 1024 adresy hostów"); return }
	ports, err := parseScanPorts(in.Ports)
	if err != nil { writeError(w, 400, err.Error()); return }
	if in.TimeoutMS == 0 { in.TimeoutMS = 650 }
	if in.TimeoutMS < 150 || in.TimeoutMS > 3000 { writeError(w, 400, "Timeout musi wynosić od 150 do 3000 ms"); return }
	if in.Workers == 0 { in.Workers = 64 }
	if in.Workers < 1 || in.Workers > 128 { writeError(w, 400, "Liczba równoległych skanów musi wynosić od 1 do 128"); return }

	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	jobs := make(chan netip.Addr)
	results := make(chan networkScanResult, hostCount)
	var wg sync.WaitGroup
	for i := 0; i < in.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil { return }
				if result, ok := scanNetworkHost(ctx, ip, ports, time.Duration(in.TimeoutMS)*time.Millisecond, in); ok {
					results <- result
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for ip := prefix.Addr(); prefix.Contains(ip); ip = ip.Next() {
			if prefix.Bits() <= 30 && (ip == prefix.Addr() || ip == lastIPv4(prefix)) { continue }
			select { case jobs <- ip: case <-ctx.Done(): return }
		}
	}()
	go func() { wg.Wait(); close(results) }()
	found := make([]networkScanResult, 0)
	for item := range results { found = append(found, item) }
	if ctx.Err() != nil && r.Context().Err() != nil { return }
	sort.Slice(found, func(i, j int) bool { return found[i].IP < found[j].IP })
	s.audit(r, "network.scan", fmt.Sprintf("%s · %d urządzeń wykrytych", in.CIDR, len(found)))
	write(w, 200, map[string]any{"items": found, "scanned": hostCount, "found": len(found), "cidr": prefix.String(), "duration_ms": time.Since(started).Milliseconds()})
}

func lastIPv4(prefix netip.Prefix) netip.Addr {
	n := prefix.Addr().As4()
	hostBits := uint(32-prefix.Bits())
	mask := uint32(0xffffffff)
	if hostBits < 32 { mask = (uint32(1)<<hostBits)-1 }
	v := uint32(n[0])<<24 | uint32(n[1])<<16 | uint32(n[2])<<8 | uint32(n[3])
	v |= mask
	return netip.AddrFrom4([4]byte{byte(v>>24), byte(v>>16), byte(v>>8), byte(v)})
}

func parseScanPorts(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" { raw = "22,80,443,8728,8729" }
	seen := map[int]bool{}
	out := []int{}
	for _, part := range strings.Split(raw, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || p < 1 || p > 65535 { return nil, fmt.Errorf("Nieprawidłowa lista portów") }
		if !seen[p] { seen[p] = true; out = append(out, p) }
	}
	if len(out) == 0 || len(out) > 16 { return nil, fmt.Errorf("Wybierz od 1 do 16 portów") }
	return out, nil
}

func scanNetworkHost(ctx context.Context, ip netip.Addr, ports []int, timeout time.Duration, in networkScanRequest) (networkScanResult, bool) {
	type probe struct { port int; open bool }
	ch := make(chan probe, len(ports))
	var wg sync.WaitGroup
	for _, port := range ports {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			dialCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
			if err == nil { _ = conn.Close(); ch <- probe{port: port, open: true} } else { ch <- probe{port: port} }
		}(port)
	}
	wg.Wait()
	close(ch)
	open := map[int]bool{}
	for p := range ch { if p.open { open[p.port] = true } }
	snmpInfo := map[string]string(nil)
	if in.SNMPCommunity != "" {
		port:=in.SNMPPort; if port==0 { port=161 }; version:=in.SNMPVersion; if version=="" { version="2c" }
		if info,err:=probeSNMP(ctx,ip.String(),uint16(port),in.SNMPCommunity,version,timeout); err==nil { snmpInfo=info; open[port]=true }
	}
	if len(open) == 0 { return networkScanResult{}, false }
	out := networkScanResult{IP: ip.String(), Identity: "—", Model: "—", RouterOS: "—", SSH: open[22], REST: "Niepotwierdzony", Method: "TCP connect", LastSeen: time.Now().Format(time.RFC3339), FoundBy: "Skan portów TCP", Status: "Online"}
	if snmpInfo!=nil {
		out.Identity=snmpInfo["name"]; if out.Identity=="" { out.Identity=ip.String() }
		out.Model=snmpInfo["descr"]; if out.Model=="" { out.Model="Urządzenie SNMP" }
		out.Method="SNMP"; out.FoundBy="SNMP"; out.REST="SNMP dostępny"
	}
	for port := range open { out.OpenPorts = append(out.OpenPorts, port) }
	// RouterOS REST is served by the WebFig service. First probe without credentials;
	// credentials are sent only after the endpoint explicitly asks for authentication.
	restPort := 0
	if open[443] { restPort = 443 } else if open[80] { restPort = 80 }
	if restPort != 0 {
		out.RESTPort = restPort
		scheme := "https"
		if restPort == 80 { scheme = "http" }
		base := fmt.Sprintf("%s://%s:%d/rest", scheme, ip.String(), restPort)
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: in.TLSSkipVerify}, ResponseHeaderTimeout: timeout}
		client := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		defer tr.CloseIdleConnections()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/system/resource", nil)
		if req != nil {
			req.Header.Set("Accept", "application/json")
			resp, err := client.Do(req)
			if err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10)); resp.Body.Close()
				if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusOK {
					out.REST = "Dostępny"
					out.Method = "RouterOS REST + TCP"
					out.FoundBy = "RouterOS REST / skan TCP"
					if resp.StatusCode == http.StatusOK { fillScanMetadata(&out, body) }
					if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && in.Username != "" && in.Password != "" {
						req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/system/resource", nil)
						if req2 != nil {
							req2.SetBasicAuth(in.Username, in.Password); req2.Header.Set("Accept", "application/json")
							if resp2, e := client.Do(req2); e == nil {
								b, _ := io.ReadAll(io.LimitReader(resp2.Body, 256<<10)); resp2.Body.Close()
								if resp2.StatusCode >= 200 && resp2.StatusCode < 300 { fillScanMetadata(&out, b); out.REST = "Dostępny · uwierzytelniono" }
							}
						}
					}
					if out.Identity == "—" && out.REST != "Niepotwierdzony" { out.Identity = "RouterOS" }
					if out.REST != "Niepotwierdzony" {
						if identity := readScanIdentity(ctx, client, base, in.Username, in.Password); identity != "" { out.Identity = identity }
					}
				}
			}
		}
	}
	return out, true
}

func fillScanMetadata(out *networkScanResult, body []byte) {
	var rows []map[string]any
	var obj map[string]any
	if json.Unmarshal(body, &rows) == nil && len(rows) > 0 { obj = rows[0] } else { _ = json.Unmarshal(body, &obj) }
	if v, ok := obj["board-name"]; ok && v != nil { out.Model = fmt.Sprint(v) }
	if v, ok := obj["version"]; ok && v != nil { out.RouterOS = fmt.Sprint(v) }
	// RouterOS resource does not include identity; it is read separately by the UI's device view.
	if out.Model != "—" || out.RouterOS != "—" { out.Identity = "RouterOS" }
}

func readScanIdentity(ctx context.Context, client *http.Client, base, username, password string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/system/identity", nil)
	if err != nil { return "" }
	if username != "" && password != "" { req.SetBasicAuth(username, password) }
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil { return "" }
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 { return "" }
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil { return "" }
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil { return "" }
	if value, ok := obj["name"]; ok { return fmt.Sprint(value) }
	return ""
}
