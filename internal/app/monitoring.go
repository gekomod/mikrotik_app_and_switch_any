package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// monitorLoop keeps device status and monitoring history fresh even when nobody
// has the dashboard open. Each device is queried independently so one offline
// router cannot block the rest of the fleet for more than its timeout.
func (s *Server) monitorLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		s.collectFleetSample()
	}
}

func (s *Server) collectFleetSample() {
	rows, err := s.db.Query("SELECT id FROM devices ORDER BY id")
	if err != nil {
		return
	}
	ids := make([]int, 0)
	for rows.Next() {
		var id int
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	_ = rows.Close()

	for _, id := range ids {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		s.collectDeviceSample(ctx, id)
		cancel()
	}
}

func (s *Server) collectDeviceSample(ctx context.Context, id int) {
	d, err := s.readDevice(strconv.Itoa(id))
	if err != nil {
		return
	}
	resource, err := s.routerGet(ctx, d, "system/resource")
	if err != nil {
		_, _ = s.db.Exec("UPDATE devices SET status='offline' WHERE id=?", id)
		return
	}

	var items []map[string]any
	if err := json.Unmarshal(resource, &items); err != nil || len(items) == 0 {
		_, _ = s.db.Exec("UPDATE devices SET status='offline' WHERE id=?", id)
		return
	}
	r := items[0]
	model := valueString(r["board-name"])
	version := valueString(r["version"])
	_, _ = s.db.Exec(
		"UPDATE devices SET status='online',last_seen=CURRENT_TIMESTAMP,model=CASE WHEN ?='' THEN model ELSE ? END,routeros_version=CASE WHEN ?='' THEN routeros_version ELSE ? END WHERE id=?",
		model, model, version, version, id,
	)

	// SNMP currently supplies identity and uptime only. It must not create
	// misleading zero-valued CPU/RAM samples.
	if d.Transport == "snmp" {
		return
	}

	cpu, _ := strconv.Atoi(valueString(r["cpu-load"]))
	free, _ := strconv.ParseInt(valueString(r["free-memory"]), 10, 64)
	total, _ := strconv.ParseInt(valueString(r["total-memory"]), 10, 64)
	var temperature any
	if health, healthErr := s.routerGet(ctx, d, "system/health"); healthErr == nil {
		var sensors []map[string]any
		if json.Unmarshal(health, &sensors) == nil {
			for _, sensor := range sensors {
				name := valueString(sensor["name"])
				if name == "temperature" || name == "cpu-temperature" {
					if n, parseErr := strconv.ParseFloat(valueString(sensor["value"]), 64); parseErr == nil {
						temperature = n
						break
					}
				}
			}
		}
	}
	_, _ = s.db.Exec(
		"INSERT INTO monitoring_samples(device_id,cpu_load,free_memory,total_memory,temperature_c) VALUES(?,?,?,?,?)",
		id, cpu, free, total, temperature,
	)
	_, _ = s.db.Exec(
		"DELETE FROM monitoring_samples WHERE device_id=? AND id NOT IN (SELECT id FROM monitoring_samples WHERE device_id=? ORDER BY sampled_at DESC,id DESC LIMIT 120)",
		id, id,
	)
}

func valueString(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
