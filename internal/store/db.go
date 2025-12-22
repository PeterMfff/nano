package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"time"

	bolt "go.etcd.io/bbolt" // Cần chạy: go get go.etcd.io/bbolt
)

// Account: Cấu trúc dữ liệu tài khoản
type Account struct {
	ProxyUser    string `json:"proxy_user"`
	TargetIP     string `json:"target_ip"`
	TargetUser   string `json:"target_user"`
	AuthType     string `json:"auth_type"`
	VaultRole    string `json:"vault_role"`
	StaticSecret string `json:"static_secret"`
}

// MiniVault: Quản lý kết nối DB và Key mã hóa
type MiniVault struct {
	db  *bolt.DB
	key []byte
}

// NewMiniVault: Khởi tạo Vault với đường dẫn DB và Master Key
func NewMiniVault(path string, masterKeyString string) (*MiniVault, error) {
	// Master Key bắt buộc phải 32 ký tự để dùng AES-256
	if len(masterKeyString) != 32 {
		return nil, fmt.Errorf("master key phải đúng 32 ký tự (hiện tại: %d)", len(masterKeyString))
	}

	// Mở database BoltDB
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		return nil, err
	}

	// Tạo bucket "accounts" nếu chưa có
	err = db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte("accounts"))
		return err
	})
	if err != nil {
		return nil, err
	}

	return &MiniVault{db: db, key: []byte(masterKeyString)}, nil
}

// --- KHU VỰC BẢO MẬT (PRIVATE) ---

// encrypt: Mã hóa AES-GCM -> Trả về Base64
func (v *MiniVault) encrypt(data []byte) (string, error) {
	block, err := aes.NewCipher(v.key)
	if err != nil { return "", err }
	
	gcm, err := cipher.NewGCM(block)
	if err != nil { return "", err }
	
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil { return "", err }
	
	// Seal: Mã hóa và xác thực
	ciphertext := gcm.Seal(nonce, nonce, data, nil)
	
	// Encode Base64 để lưu trữ an toàn dưới dạng text/json
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// decrypt: Giải mã Base64 -> AES-GCM -> Plaintext
func (v *MiniVault) decrypt(b64Data string) ([]byte, error) {
	// Decode Base64 trước
	ciphertext, err := base64.StdEncoding.DecodeString(b64Data)
	if err != nil { return nil, err }

	block, err := aes.NewCipher(v.key)
	if err != nil { return nil, err }
	
	gcm, err := cipher.NewGCM(block)
	if err != nil { return nil, err }
	
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize { return nil, fmt.Errorf("ciphertext too short") }
	
	nonce, actualCiphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	
	// Open: Giải mã
	return gcm.Open(nil, nonce, actualCiphertext, nil)
}

// --- CÁC HÀM PUBLIC ---

// SaveAccount: Lưu tài khoản (Tự động MÃ HÓA mật khẩu)
func (v *MiniVault) SaveAccount(acc Account) error {
	return v.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("accounts"))
		
		// Tạo Key cho DB: User|IP (Ví dụ: jame|192.168.1.10)
		dbKey := fmt.Sprintf("%s|%s", acc.ProxyUser, acc.TargetIP)
		
		// [QUAN TRỌNG] Nếu có mật khẩu tĩnh, hãy mã hóa nó
		if acc.AuthType == "static" && acc.StaticSecret != "" {
			encSecret, err := v.encrypt([]byte(acc.StaticSecret))
			if err == nil {
				acc.StaticSecret = encSecret // Ghi đè mật khẩu thật bằng chuỗi mã hóa Base64
			} else {
				return fmt.Errorf("encryption failed: %v", err)
			}
		}

		// Chuyển Struct thành JSON để lưu vào BoltDB
		data, err := json.Marshal(acc)
		if err != nil {
			return err
		}
		
		return b.Put([]byte(dbKey), data)
	})
}

// GetAccount: Lấy tài khoản (Tự động GIẢI MÃ mật khẩu)
func (v *MiniVault) GetAccount(proxyUser, targetIP string) (*Account, error) {
	var acc Account
	
	err := v.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("accounts"))
		data := b.Get([]byte(fmt.Sprintf("%s|%s", proxyUser, targetIP)))
		if data == nil {
			return fmt.Errorf("not found")
		}
		return json.Unmarshal(data, &acc)
	})
	if err != nil { return nil, err }

	// [QUAN TRỌNG] Nếu là mật khẩu tĩnh, tiến hành giải mã
	if acc.AuthType == "static" && acc.StaticSecret != "" {
		dec, err := v.decrypt(acc.StaticSecret)
		if err == nil {
			acc.StaticSecret = string(dec) // Trả về mật khẩu gốc (Plaintext) để SSH sử dụng
		} else {
			// Nếu giải mã thất bại (do sai key hoặc lỗi file), xoá mật khẩu để đảm bảo an toàn
			acc.StaticSecret = ""
			// Có thể log lỗi ở đây nếu cần
		}
	}
	
	return &acc, nil
}

// ListAccounts: Liệt kê danh sách (ẨN MẬT KHẨU)
func (v *MiniVault) ListAccounts() ([]Account, error) {
	var list []Account
	
	err := v.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("accounts"))
		
		return b.ForEach(func(k, v []byte) error {
			var acc Account
			if err := json.Unmarshal(v, &acc); err != nil {
				return nil // Bỏ qua bản ghi lỗi
			}
			
			// Tuyệt đối không trả về mật khẩu (dù là mã hóa hay chưa) ra giao diện Web
			acc.StaticSecret = "*** ENCRYPTED ***"
			
			list = append(list, acc)
			return nil
		})
	})
	
	return list, err
}

// Close: Đóng kết nối DB khi tắt app
func (v *MiniVault) Close() error {
	return v.db.Close()
}
