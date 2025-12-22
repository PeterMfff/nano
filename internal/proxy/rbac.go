package proxy

import (
	"encoding/json"
	"log"
	"os"
	"sync"
)

// [CẬP NHẬT] Thêm trường RecordSession
type Policy struct {
	Role          string
	AllowedTargets []string
	RecordSession bool
}

// Struct dùng để map dữ liệu từ file JSON (giống PolicyConfig ở main.go)
type jsonPolicyConfig struct {
	User          string   `json:"user"`
	Role          string   `json:"role"`
	Targets       []string `json:"targets"`
	RecordSession bool     `json:"record_session"`
}

type RBACService struct {
	mu       sync.RWMutex // Khóa an toàn luồng (Thread-safe)
	policies map[string]Policy
}

func NewRBACService() *RBACService {
	return &RBACService{
		policies: make(map[string]Policy),
	}
}

// [CẬP NHẬT] Thêm tham số recordSession và dùng Lock
func (r *RBACService) AddPolicy(user, role string, targets []string, recordSession bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.policies[user] = Policy{
		Role:           role,
		AllowedTargets: targets,
		RecordSession:  recordSession,
	}
}

// [QUAN TRỌNG] CheckAccess trả về con trỏ Policy và dùng RLock (Read Lock)
func (r *RBACService) CheckAccess(user, targetIP string) (*Policy, bool) {
	r.mu.RLock() // Chỉ khóa đọc, cho phép nhiều người check cùng lúc
	defer r.mu.RUnlock()

	policy, exists := r.policies[user]
	if !exists {
		return nil, false
	}

	for _, t := range policy.AllowedTargets {
		if t == "*" || t == targetIP {
			// Trả về bản sao của policy để đảm bảo an toàn
			return &policy, true
		}
	}
	return nil, false
}

// [MỚI] Hàm Reload để đọc lại file policies.json nóng
func (r *RBACService) Reload() {
	r.mu.Lock()
	defer r.mu.Unlock()

	log.Println("[RBAC] Đang Reload lại cấu hình từ policies.json...")

	// 1. Đọc file
	bytes, err := os.ReadFile("policies.json")
	if err != nil {
		log.Printf("[RBAC] Lỗi đọc file policies.json: %v", err)
		return
	}

	// 2. Parse JSON
	var configs []jsonPolicyConfig
	if err := json.Unmarshal(bytes, &configs); err != nil {
		log.Printf("[RBAC] Lỗi cú pháp JSON khi reload: %v", err)
		return
	}

	// 3. Reset map cũ và nạp mới
	r.policies = make(map[string]Policy) // Xóa dữ liệu cũ
	for _, p := range configs {
		r.policies[p.User] = Policy{
			Role:           p.Role,
			AllowedTargets: p.Targets,
			RecordSession:  p.RecordSession,
		}
	}

	log.Printf("[RBAC] Reload thành công! Đã cập nhật %d policies.", len(r.policies))
}
