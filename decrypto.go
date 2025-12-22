package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Cấu trúc dữ liệu (Đã bổ sung VaultRole để hiển thị tên Role JIT)
type Account struct {
	ProxyUser    string `json:"proxy_user"`
	TargetIP     string `json:"target_ip"`
	TargetUser   string `json:"target_user"`
	AuthType     string `json:"auth_type"`
	VaultRole    string `json:"vault_role"`    // [MỚI] Thêm trường này để hiện tên Role
	StaticSecret string `json:"static_secret"`
}

// Hàm giải mã AES-256
func decrypt(b64Data string, key []byte) (string, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(b64Data)
	if err != nil { return "", err }

	block, err := aes.NewCipher(key)
	if err != nil { return "", err }

	gcm, err := cipher.NewGCM(block)
	if err != nil { return "", err }

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize { return "", fmt.Errorf("ciphertext too short") }

	nonce, actualCiphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, actualCiphertext, nil)
	return string(plaintext), err
}

func main() {
	// 1. Lấy Master Key
	masterKey := os.Getenv("MINI_VAULT_KEY")
	if len(masterKey) != 32 {
		masterKey = "12345678901234567890123456789012"
		fmt.Println("[WARN] Đang dùng Key mặc định (1234...) để giải mã.")
	}
	fmt.Printf("[INFO] Master Key: %s\n", masterKey)

	// 2. Mở file Database
	dbPath := "vault.db"
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		log.Fatal("Lỗi: Không tìm thấy file vault.db!")
	}

	// Mở chế độ Read-Only để an toàn hơn khi inspect
	db, err := bolt.Open(dbPath, 0666, &bolt.Options{ReadOnly: true, Timeout: 1 * time.Second})
	if err != nil {
		log.Fatalf("Không thể mở DB (Hãy tắt server 'main.go' trước khi chạy tool này): %v", err)
	}
	defer db.Close()

	// 3. Đọc và Hiển thị
	fmt.Println("\n--- DANH SÁCH DỮ LIỆU TRONG KÉT SẮT (DECRYPTED) ---")
	// Định dạng cột cho đẹp
	fmt.Printf("%-10s | %-15s | %-10s | %-20s | %s\n", 
		"PROXY USER", "TARGET IP", "T.USER", "TYPE / ROLE", "MẬT KHẨU (DECRYPTED)")
	fmt.Println("--------------------------------------------------------------------------------------")

	err = db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("accounts"))
		if b == nil {
			return fmt.Errorf("Bucket 'accounts' rỗng")
		}

		b.ForEach(func(k, v []byte) error {
			var acc Account
			json.Unmarshal(v, &acc)

			// Logic hiển thị thông minh
			typeDisplay := ""
			secretDisplay := ""

			if acc.AuthType == "jit" {
				// Nếu là JIT: Hiển thị tên Role
				typeDisplay = fmt.Sprintf("JIT (%s)", acc.VaultRole)
				secretDisplay = "(Auto Certificate)" // Không có pass tĩnh
			} else {
				// Nếu là Static: Hiển thị pass đã giải mã
				typeDisplay = "STATIC PASS"
				if acc.StaticSecret != "" {
					decrypted, err := decrypt(acc.StaticSecret, []byte(masterKey))
					if err == nil {
						secretDisplay = decrypted // Hiện pass thật
					} else {
						secretDisplay = fmt.Sprintf("[LỖI GIẢI MÃ: %v]", err)
					}
				} else {
					secretDisplay = "(Chưa set pass)"
				}
			}

			// In ra dòng dữ liệu
			fmt.Printf("%-10s | %-15s | %-10s | %-20s | %s\n", 
				acc.ProxyUser, acc.TargetIP, acc.TargetUser, typeDisplay, secretDisplay)
			return nil
		})
		return nil
	})

	if err != nil {
		log.Printf("Lỗi: %v", err)
	}
	fmt.Println("--------------------------------------------------------------------------------------")
}
