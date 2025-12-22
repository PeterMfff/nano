package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
)

// Master Key nên dài 32 bytes (cho AES-256).
// Trong thực tế, KHÔNG ĐƯỢC hardcode thế này mà phải lấy từ Environment Variable.
// Ví dụ: os.Getenv("PAM_MASTER_KEY")
var MasterKey = []byte("01234567890123456789012345678901") // 32 ký tự

// Hàm khởi tạo để load key từ môi trường (Gọi ở main.go)
func LoadMasterKey() {
	keyEnv := os.Getenv("PAM_MASTER_KEY")
	if len(keyEnv) == 32 {
		MasterKey = []byte(keyEnv)
	}
}

// Encrypt: Mã hóa plaintext -> Base64 string
func Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	
	// 1. Tạo Cipher Block
	block, err := aes.NewCipher(MasterKey)
	if err != nil {
		return "", err
	}

	// 2. Tạo GCM (Galois/Counter Mode)
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// 3. Tạo Nonce (Số ngẫu nhiên duy nhất cho mỗi lần mã hóa)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	// 4. Mã hóa (Seal) = Nonce + Ciphertext + AuthTag
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)

	// 5. Chuyển sang Base64 để lưu vào JSON không bị lỗi font
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Decrypt: Giải mã Base64 string -> plaintext
func Decrypt(cryptoText string) (string, error) {
	if cryptoText == "" {
		return "", nil
	}

	// 1. Decode Base64 về dạng byte
	data, err := base64.StdEncoding.DecodeString(cryptoText)
	if err != nil {
		return "", err
	}

	// 2. Tạo Cipher Block
	block, err := aes.NewCipher(MasterKey)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// 3. Tách Nonce và Ciphertext
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", errors.New("dữ liệu mã hóa không hợp lệ")
	}
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]

	// 4. Giải mã (Open)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("sai Master Key hoặc dữ liệu bị sửa đổi")
	}

	return string(plaintext), nil
}
