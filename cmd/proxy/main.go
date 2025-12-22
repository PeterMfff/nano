package main

import (
	"encoding/json"
	"log"
	"net"
	"os"

	"github.com/Entidi89/ssh_proxy1/internal/proxy"
	"github.com/Entidi89/ssh_proxy1/internal/store" // Import Store (BoltDB)
	"github.com/Entidi89/ssh_proxy1/internal/vault"
	"github.com/Entidi89/ssh_proxy1/internal/web"   // Import Web Admin
)

// Cấu trúc để hứng dữ liệu từ file JSON (RBAC)
type PolicyConfig struct {
	User          string   `json:"user"`
	Role          string   `json:"role"`
	Targets       []string `json:"targets"`
	RecordSession bool     `json:"record_session"`
}

func main() {
	// --- 1. Khởi động HashiCorp Vault Client (CA Authority) ---
	log.Println("[INIT] Đang khởi động Core PAM Engine...")
	vaultAddr := os.Getenv("VAULT_ADDR")
	vaultToken := os.Getenv("VAULT_TOKEN")

	// Nếu chạy local dev thì có thể set cứng tạm (nhưng khuyến khích dùng env)
	if vaultAddr == "" { vaultAddr = "http://127.0.0.1:8200" }
	if vaultToken == "" { vaultToken = "root" }

	vaultClient, err := vault.NewVaultClient(vaultAddr, vaultToken)
	if err != nil {
		log.Fatalf("Lỗi kết nối Vault: %v", err)
	}

	// Cấu hình hệ thống (Tạo Key, Role...)
	if err := vaultClient.ConfigurePAMSystem(); err != nil {
		log.Fatalf("Lỗi khởi tạo hệ thống PAM: %v", err)
	}

	// --- 2. Khởi động Mini-Vault (Encrypted Storage) ---
	log.Println("[INIT] Đang khởi động Mini-Vault Storage (Encrypted)...")
	
	// [QUAN TRỌNG] Lấy Master Key để mã hóa dữ liệu
	// Key bắt buộc phải dài 32 ký tự để dùng thuật toán AES-256
	masterKey := os.Getenv("MINI_VAULT_KEY")
	
	// Nếu chưa set key hoặc key sai độ dài, dùng key mặc định (CHỈ DÙNG CHO TEST/DEV)
	if len(masterKey) != 32 {
		log.Println("[WARN] MINI_VAULT_KEY không đúng 32 ký tự hoặc chưa set.")
		log.Println("[WARN] -> Hệ thống sẽ dùng Key mặc định: '12345678901234567890123456789012'")
		masterKey = "12345678901234567890123456789012"
	}

	// Khởi tạo DB với tên file là 'vault.db' và Master Key
	miniVault, err := store.NewMiniVault("vault.db", masterKey)
	if err != nil {
		log.Fatalf("Lỗi khởi tạo MiniVault (BoltDB): %v", err)
	}
	// Đảm bảo đóng DB khi chương trình dừng để không bị hỏng file
	defer miniVault.Close()

	// --- 3. Khởi tạo RBAC Service (Cần tạo trước Web Admin) ---
	rbacService := proxy.NewRBACService()

	// --- 4. Khởi động Web Admin (Dashboard) ---
	// Web Admin sẽ chạy ở một goroutine riêng (song song)
	log.Println("[ADMIN] Web Dashboard đang chạy tại http://localhost:8080")
	go web.StartAdminServer(miniVault, rbacService, "8080")

	// --- 5. Nạp cấu hình RBAC ban đầu TỪ FILE JSON (Nếu có) ---
	// File này chỉ chứa Policy (quyền), không chứa mật khẩu nên đọc bình thường
	log.Println("[INIT] Đang đọc cấu hình Policy từ policies.json...")
	configFile, err := os.ReadFile("policies.json")
	if err == nil {
		// Chỉ nạp nếu file tồn tại
		var policies []PolicyConfig
		if err := json.Unmarshal(configFile, &policies); err == nil {
			for _, p := range policies {
				log.Printf(">>> Nạp Policy: User=%s | Role=%s | Targets=%v", p.User, p.Role, p.Targets)
				rbacService.AddPolicy(p.User, p.Role, p.Targets, p.RecordSession)
			}
		} else {
			log.Printf("[ERROR] File policies.json lỗi cú pháp: %v", err)
		}
	} else {
		log.Println("[INFO] Không tìm thấy policies.json, bắt đầu với danh sách trống.")
	}
	log.Println("[INIT] Đã nạp xong danh sách phân quyền (RBAC).")

	// --- 6. Khởi động Server Proxy (SSH Listener) ---
	listener, err := net.Listen("tcp", "0.0.0.0:3023")
	if err != nil {
		log.Fatalf("Không thể mở port 3023: %v", err)
	}
	defer listener.Close()

	log.Println("[PROXY] SSH Server đang chạy tại 0.0.0.0:3023...")
	log.Println("[READY] Hệ thống đã sẵn sàng phục vụ!")

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Lỗi chấp nhận kết nối: %v", err)
			continue
		}
		
		// Xử lý kết nối SSH: Truyền đầy đủ Vault Client, RBAC và Storage
		go proxy.HandleConnection(conn, vaultClient, rbacService, miniVault)
	}
}
