package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil { panic(err) }
	return hex.EncodeToString(b)
}

// LoadOrCreateKey keeps device credentials encrypted outside the SQLite database.
func LoadOrCreateKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, "app.key")
	if b, err := os.ReadFile(path); err == nil {
		if len(b) != 32 { return nil, errors.New("invalid application encryption key") }
		return b, nil
	} else if !os.IsNotExist(err) { return nil, err }
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil { return nil, err }
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if os.IsExist(err) { return os.ReadFile(path) }
		return nil, err
	}
	if _, err = f.Write(b); err != nil { f.Close(); return nil, err }
	if err = f.Close(); err != nil { return nil, err }
	return b, nil
}

func seal(key, plain []byte) ([]byte, error) {
	if len(key) != 32 { sum := sha256.Sum256(key); key = sum[:] }
	block, err := aes.NewCipher(key); if err != nil { return nil, err }
	gcm, err := cipher.NewGCM(block); if err != nil { return nil, err }
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil { return nil, err }
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func unseal(key, ciphertext []byte) ([]byte, error) {
	if len(key) != 32 { sum := sha256.Sum256(key); key = sum[:] }
	block, err := aes.NewCipher(key); if err != nil { return nil, err }
	gcm, err := cipher.NewGCM(block); if err != nil { return nil, err }
	if len(ciphertext) < gcm.NonceSize() { return nil, errors.New("invalid encrypted credential") }
	return gcm.Open(nil, ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():], nil)
}
