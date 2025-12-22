# 1. Bảo Vault lưu dữ liệu vào thư mục ta vừa tạo
storage "file" {
  path = "./vault-data"
}

# 2. Cấu hình mạng (Lắng nghe mọi IP, cổng 8200)
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = 1
}

# 3. Các cài đặt khác
ui = true
disable_mlock = true
api_addr = "http://127.0.0.1:8200"
