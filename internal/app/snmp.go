package app

import (
 "context"
 "encoding/json"
 "fmt"
 "strings"
 "time"

 "github.com/gosnmp/gosnmp"
)

func snmpVersion(v string) gosnmp.SnmpVersion {
 if v == "1" { return gosnmp.Version1 }
 return gosnmp.Version2c
}

func probeSNMP(ctx context.Context, host string, port uint16, community, version string, timeout time.Duration) (map[string]string, error) {
 if timeout <= 0 { timeout = 2*time.Second }
 g := &gosnmp.GoSNMP{Target:host, Port:port, Community:community, Version:snmpVersion(version), Timeout:timeout, Retries:0, MaxOids:4}
 if err := g.Connect(); err != nil { return nil, err }
 defer g.Conn.Close()
 p, err := g.Get([]string{".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.2.0", ".1.3.6.1.2.1.1.3.0"})
 if err != nil { return nil, err }
 if p == nil { return nil, fmt.Errorf("brak odpowiedzi SNMP") }
 out := map[string]string{}
 for _, v := range p.Variables {
  if v.Value == nil { continue }
  value := fmt.Sprint(v.Value)
  switch strings.TrimPrefix(v.Name, ".") {
  case "1.3.6.1.2.1.1.5.0": out["name"] = value
  case "1.3.6.1.2.1.1.1.0": out["descr"] = value
  case "1.3.6.1.2.1.1.2.0": out["object_id"] = value
  case "1.3.6.1.2.1.1.3.0": out["uptime"] = value
  }
 }
 if len(out) == 0 { return nil, fmt.Errorf("urządzenie nie zwróciło danych SNMP") }
 return out, nil
}

func snmpEndpoint(ctx context.Context, d storedDevice, endpoint string) (json.RawMessage, error) {
 info, err := probeSNMP(ctx, d.Address, uint16(d.Port), string(d.Password), d.SNMPVersion, 3*time.Second)
 if err != nil { return nil, err }
 rows := []map[string]any{{"name":info["name"], "board-name":info["descr"], "version":"", "uptime":info["uptime"], "platform":info["object_id"]}}
 if endpoint == "system/resource" { b, _ := json.Marshal(rows); return b, nil }
 if endpoint == "system/health" { return json.RawMessage("[]"), nil }
 return nil, fmt.Errorf("ten widok wymaga RouterOS REST API; przez SNMP dostępne są podstawowe informacje systemowe")
}
