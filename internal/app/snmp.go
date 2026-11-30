package app

import (
 "context"
 "encoding/json"
 "fmt"
 "strings"
 "time"

 "github.com/gosnmp/gosnmp"
)

type snmpCredentials struct {
 Username string `json:"username"`
 Level string `json:"level"`
 AuthProtocol string `json:"auth_protocol"`
 AuthPassword string `json:"auth_password"`
 PrivProtocol string `json:"priv_protocol"`
 PrivPassword string `json:"priv_password"`
 ContextName string `json:"context_name"`
}

func snmpVersion(v string) gosnmp.SnmpVersion {
 if v == "1" { return gosnmp.Version1 }
 if v == "3" { return gosnmp.Version3 }
 return gosnmp.Version2c
}
func snmpAuth(v string) gosnmp.SnmpV3AuthProtocol {
 switch strings.ToUpper(v) {
 case "MD5": return gosnmp.MD5
 case "SHA224": return gosnmp.SHA224
 case "SHA256": return gosnmp.SHA256
 case "SHA384": return gosnmp.SHA384
 case "SHA512": return gosnmp.SHA512
 default: return gosnmp.SHA
 }
}
func snmpPriv(v string) gosnmp.SnmpV3PrivProtocol {
 switch strings.ToUpper(v) {
 case "DES": return gosnmp.DES
 case "AES192": return gosnmp.AES192
 case "AES256": return gosnmp.AES256
 default: return gosnmp.AES
 }
}
func probeSNMP(ctx context.Context, host string, port uint16, community, version string, timeout time.Duration) (map[string]string, error) {
 return probeSNMPWithCredentials(ctx,host,port,community,version,snmpCredentials{},timeout)
}
func probeSNMPWithCredentials(ctx context.Context, host string, port uint16, community, version string, credentials snmpCredentials, timeout time.Duration) (map[string]string, error) {
 if timeout <= 0 { timeout = 2*time.Second }
 g := &gosnmp.GoSNMP{Target:host, Port:port, Community:community, Version:snmpVersion(version), Timeout:timeout, Retries:0, MaxOids:4, Context:ctx}
 if version == "3" {
  flags:=gosnmp.NoAuthNoPriv
  params:=&gosnmp.UsmSecurityParameters{UserName:credentials.Username,AuthenticationProtocol:gosnmp.NoAuth,PrivacyProtocol:gosnmp.NoPriv}
  switch credentials.Level {
  case "authNoPriv":
   flags=gosnmp.AuthNoPriv
   params.AuthenticationProtocol=snmpAuth(credentials.AuthProtocol)
   params.AuthenticationPassphrase=credentials.AuthPassword
  case "authPriv":
   flags=gosnmp.AuthPriv
   params.AuthenticationProtocol=snmpAuth(credentials.AuthProtocol)
   params.AuthenticationPassphrase=credentials.AuthPassword
   params.PrivacyProtocol=snmpPriv(credentials.PrivProtocol)
   params.PrivacyPassphrase=credentials.PrivPassword
  case "", "noAuthNoPriv":
   flags=gosnmp.NoAuthNoPriv
  default: return nil,fmt.Errorf("nieprawidłowy poziom zabezpieczeń SNMPv3")
  }
  g.SecurityModel=gosnmp.UserSecurityModel
  g.MsgFlags=flags
  g.SecurityParameters=params
  g.ContextName=credentials.ContextName
 }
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
 var creds snmpCredentials
 if d.SNMPVersion=="3" {
  if err:=json.Unmarshal(d.Password,&creds);err!=nil{return nil,fmt.Errorf("nie można odczytać zabezpieczonych danych SNMPv3")}
 }
 info, err := probeSNMPWithCredentials(ctx, d.Address, uint16(d.Port), string(d.Password), d.SNMPVersion, creds, 3*time.Second)
 if err != nil { return nil, err }
 rows := []map[string]any{{"name":info["name"], "board-name":info["descr"], "version":"", "uptime":info["uptime"], "platform":info["object_id"]}}
 if endpoint == "system/resource" { b, _ := json.Marshal(rows); return b, nil }
 if endpoint == "system/health" { return json.RawMessage("[]"), nil }
 return nil, fmt.Errorf("ten widok wymaga RouterOS REST API; przez SNMP dostępne są podstawowe informacje systemowe")
}
