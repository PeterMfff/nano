package web

import (
	"encoding/json"
	"io/ioutil"
	"log"
	"net/http"
	"sync"

	"github.com/Entidi89/ssh_proxy1/internal/proxy"
	"github.com/Entidi89/ssh_proxy1/internal/store"
)

// Cấu trúc để đọc/ghi file policies.json
type PolicyConfig struct {
	User          string   `json:"user"`
	Role          string   `json:"role"`
	Targets       []string `json:"targets"`
	RecordSession bool     `json:"record_session"`
}

var mu sync.Mutex

// Helper: Cập nhật file policies.json
func updatePolicyFile(proxyUser, role, targetIP string) {
	mu.Lock()
	defer mu.Unlock()

	filePath := "policies.json"
	bytes, _ := ioutil.ReadFile(filePath)
	var policies []PolicyConfig
	json.Unmarshal(bytes, &policies)

	found := false
	for i, p := range policies {
		if p.User == proxyUser {
			found = true
			existsIP := false
			for _, ip := range p.Targets {
				if ip == targetIP {
					existsIP = true
					break
				}
			}
			if !existsIP {
				policies[i].Targets = append(policies[i].Targets, targetIP)
			}
			if role != "" {
				policies[i].Role = role
			}
			break
		}
	}

	if !found {
		newPolicy := PolicyConfig{
			User:          proxyUser,
			Role:          role,
			Targets:       []string{targetIP},
			RecordSession: true,
		}
		if newPolicy.Role == "" {
			newPolicy.Role = "dev-role"
		}
		policies = append(policies, newPolicy)
	}

	newBytes, _ := json.MarshalIndent(policies, "", "  ")
	ioutil.WriteFile(filePath, newBytes, 0644)
}

// StartAdminServer
func StartAdminServer(vault *store.MiniVault, rbac *proxy.RBACService, port string) {

	http.HandleFunc("/api/accounts", func(w http.ResponseWriter, r *http.Request) {
		// API GET: Lấy danh sách
		if r.Method == "GET" {
			list, _ := vault.ListAccounts()
			json.NewEncoder(w).Encode(list)
			return
		}
		// API POST: Thêm mới
		if r.Method == "POST" {
			var acc store.Account
			// Decode JSON từ Web
			if err := json.NewDecoder(r.Body).Decode(&acc); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}

			log.Printf("[WEB] Nhận yêu cầu lưu: %s -> %s (User đích: %s)", acc.ProxyUser, acc.TargetIP, acc.TargetUser)

			if acc.ProxyUser == "" || acc.TargetIP == "" {
				http.Error(w, "Thiếu ProxyUser hoặc TargetIP", 400)
				return
			}

			// 1. Lưu vào DB
			vault.SaveAccount(acc)

			// 2. Update File JSON
			updatePolicyFile(acc.ProxyUser, acc.VaultRole, acc.TargetIP)

			// 3. Reload RBAC
			rbac.Reload()

			w.WriteHeader(200)
		}
	})

	// Giao diện HTML
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		html := `
		<!DOCTYPE html>
		<html lang="vi">
		<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width, initial-scale=1.0">
			<title>ZEN PAM Admin</title>
			<style>
				:root {
					--primary: #2C5282;
					--bg: #F0F2F5;
					--card-bg: #FFFFFF;
					--text: #333;
					--border: #E2E8F0;
				}
				body {
					font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
					background-color: var(--bg);
					margin: 0;
					padding: 0;
					color: var(--text);
				}
				
				/* Header */
				.header {
					background: #fff;
					padding: 15px 40px;
					box-shadow: 0 2px 4px rgba(0,0,0,0.05);
					display: flex;
					align-items: center;
					gap: 15px;
				}
				.logo {
					font-weight: 700;
					font-size: 20px;
					color: var(--primary);
					display: flex;
					align-items: center;
					gap: 8px;
				}
				.logo span { background: var(--primary); color: white; border-radius: 50%; width: 32px; height: 32px; display: flex; align-items: center; justify-content: center; }

				/* Layout chính */
				.main-container {
					display: flex;
					gap: 30px;
					padding: 40px;
					max-width: 1200px;
					margin: 0 auto;
					flex-wrap: wrap;
				}

				/* Card styles */
				.card {
					background: var(--card-bg);
					border-radius: 12px;
					box-shadow: 0 4px 6px rgba(0,0,0,0.05);
					padding: 30px;
					flex: 1;
					min-width: 300px;
				}
				.card-title {
					font-size: 18px;
					font-weight: 600;
					margin-bottom: 20px;
					color: #2D3748;
					border-bottom: 2px solid var(--bg);
					padding-bottom: 10px;
				}

				/* Form Elements */
				label {
					display: block;
					font-size: 14px;
					font-weight: 500;
					margin-bottom: 8px;
					color: #4A5568;
				}
				input[type="text"], select {
					width: 100%;
					padding: 10px 12px;
					margin-bottom: 20px;
					border: 1px solid var(--border);
					border-radius: 6px;
					font-size: 14px;
					box-sizing: border-box;
					transition: border 0.2s;
				}
				input[type="text"]:focus, select:focus {
					outline: none;
					border-color: var(--primary);
				}
				
				/* Radio Group cho Role */
				.role-group {
					display: flex;
					gap: 20px;
					margin-bottom: 20px;
					background: #f7fafc;
					padding: 15px;
					border-radius: 8px;
					border: 1px dashed var(--primary);
				}
				.role-option {
					display: flex;
					align-items: center;
					gap: 8px;
					cursor: pointer;
				}
				.role-option input { margin: 0; }

				/* Button */
				.btn-save {
					background-color: var(--primary);
					color: white;
					border: none;
					padding: 12px 24px;
					border-radius: 6px;
					cursor: pointer;
					font-weight: 600;
					font-size: 14px;
					width: 100%;
					transition: background 0.2s;
				}
				.btn-save:hover {
					background-color: #1A365D;
				}

				/* Table Styles */
				table {
					width: 100%;
					border-collapse: collapse;
				}
				th {
					text-align: left;
					padding: 12px;
					background-color: #F7FAFC;
					font-size: 13px;
					color: #718096;
					font-weight: 600;
				}
				td {
					padding: 12px;
					border-bottom: 1px solid var(--border);
					font-size: 14px;
				}
				tr:last-child td { border-bottom: none; }
				.hidden { display: none !important; }
				
				/* Badge cho Auth Type */
				.badge { padding: 4px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; }
				.badge-jit { background: #E6FFFA; color: #2C7A7B; }
				.badge-static { background: #FEFCBF; color: #744210; }
			</style>
		</head>
		<body>

			<div class="header">
				<div class="logo"><span>Z</span> ZEN PAM <small style="font-weight:400; font-size:12px; margin-left:10px; color:#aaa">Hybrid Mode</small></div>
			</div>

			<div class="main-container">
				<div class="card" style="max-width: 450px;">
					<div class="card-title">Thêm Quyền Truy Cập</div>
					<form id="addForm">
						<label>1. Ai truy cập (Proxy User - tên lúc SSH):</label>
						<input name="proxy_user" placeholder="VD: jame">
						
						<label>2. Vào máy nào (Target IP):</label>
						<input name="target_ip" placeholder="VD: 192.168.107.131">
						
						<label>3. Tài khoản máy đích (Target User):</label>
						<input type="text" name="target_user" value="root" placeholder="Nhập user máy đích (Mặc định: root)">
						
						<label>Loại xác thực Role:</label>
						<select name="auth_type" id="authTypeSelect" onchange="toggleAuthFields()">
							<option value="static">Mật khẩu tĩnh (Password)</option>
							<option value="jit">HashiCorp JIT (Certificate)</option>
						</select>
						
						<div id="static-group">
							<label>Nhập mật khẩu máy đích:</label>
							<input type="text" name="secret_pass" placeholder="Nhập mật khẩu ROOT thật sự vào đây">
						</div>

						<div id="jit-group" class="hidden">
							<label>Chọn Role cấp phát (JIT):</label>
							<div class="role-group">
								<label class="role-option">
									<input type="radio" name="jit_role" value="admin-role" checked>
									<span>Admin Role</span>
								</label>
								<label class="role-option">
									<input type="radio" name="jit_role" value="dev-role">
									<span>Dev Role</span>
								</label>
							</div>
						</div>
						
						<button type="button" class="btn-save" onclick="add()">Lưu Cấu Hình</button>
					</form>
				</div>

				<div class="card">
					<div class="card-title">Danh sách đã cấp quyền</div>
					<table>
						<thead>
							<tr>
								<th>Người dùng Proxy</th>
								<th>Địa chỉ IP</th>
								<th>User đích</th>
								<th>Role/Type</th>
							</tr>
						</thead>
						<tbody id="list">
							</tbody>
					</table>
				</div>
			</div>

			<script>
				// Hàm xử lý Ẩn/Hiện Form dựa trên dropdown
				function toggleAuthFields() {
					const type = document.getElementById('authTypeSelect').value;
					const staticGroup = document.getElementById('static-group');
					const jitGroup = document.getElementById('jit-group');

					if (type === 'jit') {
						staticGroup.classList.add('hidden');    // Ẩn ô nhập pass
						jitGroup.classList.remove('hidden');    // Hiện ô chọn Role
					} else {
						staticGroup.classList.remove('hidden'); // Hiện ô nhập pass
						jitGroup.classList.add('hidden');       // Ẩn ô chọn Role
					}
				}

				// Hàm tải danh sách
				function load() {
					fetch('/api/accounts').then(r=>r.json()).then(data => {
						const tbody = document.getElementById('list');
						tbody.innerHTML = data.map(i => {
							let roleDisplay = "";
							if(i.auth_type === 'jit') {
								roleDisplay = '<span class="badge badge-jit">' + i.vault_role + '</span>';
							} else {
								roleDisplay = '<span class="badge badge-static">Static Pass</span>';
							}

							return '<tr>' +
								'<td><b>' + i.proxy_user + '</b></td>' +
								'<td>' + i.target_ip + '</td>' +
								'<td>' + i.target_user + '</td>' +
								'<td>' + roleDisplay + '</td>' +
							'</tr>';
						}).join('');
					})
				}

				// Hàm lưu dữ liệu
				function add() {
					const form = document.getElementById('addForm');
					const type = form.auth_type.value;
					
					let finalRole = "";
					let finalSecret = "";

					// Logic lấy dữ liệu tùy theo loại xác thực
					if (type === 'jit') {
						const selectedRole = document.querySelector('input[name="jit_role"]:checked');
						if (selectedRole) finalRole = selectedRole.value;
					} else {
						finalSecret = form.secret_pass.value;
					}
					
					const payload = {
						proxy_user: form.proxy_user.value,
						target_ip: form.target_ip.value,
						target_user: form.target_user.value, // Bây giờ lấy giá trị từ ô nhập text
						auth_type: type,
						vault_role: finalRole,
						static_secret: finalSecret
					};
					
					fetch('/api/accounts', {
						method: 'POST', 
						headers: {'Content-Type': 'application/json'},
						body: JSON.stringify(payload)
					})
					.then(async r => {
						if(r.ok) { 
							alert('Đã lưu thành công!'); 
							load(); 
							
							// Reset form nhưng giữ lại giá trị 'root' mặc định
							form.reset();
							form.target_user.value = "root"; 
							
							toggleAuthFields(); 
						}
						else { alert('Lỗi: ' + await r.text()); }
					})
					.catch(e => alert('Lỗi mạng: '+e));
				}
				
				// Khởi chạy lần đầu
				load();
				toggleAuthFields(); 
			</script>
		</body>
		</html>`
		w.Write([]byte(html))
	})

	log.Printf("Admin Server đang chạy tại http://localhost:%s", port)
	go http.ListenAndServe(":"+port, nil)
}
