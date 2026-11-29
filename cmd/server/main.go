package main

import (
	"database/sql"
	"embed"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/gekomod/mikrotik_app_and_switch_any/internal/app"
)

//go:embed web/*
var webFS embed.FS

func main() {
	dataDir := env("DATA_DIR", "./data")
	if err := os.MkdirAll(dataDir, 0700); err != nil { log.Fatal(err) }
	dbPath := filepath.Join(dataDir, "mikrotik-central.db")
	db, err := sql.Open("sqlite3", "file:"+dbPath+"?_busy_timeout=10000&_journal_mode=WAL&_foreign_keys=on&_synchronous=NORMAL")
	if err != nil { log.Fatal(err) }
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := app.Migrate(db); err != nil { log.Fatal(err) }

	key, err := app.LoadOrCreateKey(dataDir)
	if err != nil { log.Fatal(err) }
	handler := app.New(db, webFS, key, dataDir)
	addr := env("APP_ADDR", ":3099")
	server := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5*time.Second, ReadTimeout: 15*time.Second, WriteTimeout: 120*time.Second, IdleTimeout: 60*time.Second}
	log.Printf("MikroTik Central listening on %s; database: %s", addr, dbPath)
	log.Fatal(server.ListenAndServe())
}

func env(k, fallback string) string { if v:=os.Getenv(k); v!="" { return v }; return fallback }
