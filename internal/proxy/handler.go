package proxy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/Entidi89/ssh_proxy1/internal/recorder"
	"github.com/Entidi89/ssh_proxy1/internal/store" // Import Store
	"github.com/Entidi89/ssh_proxy1/internal/vault"
	"golang.org/x/crypto/ssh"
)

// getOrCreateHostKey: Hàm này giúp Proxy "nhớ" chìa khóa của mình
func getOrCreateHostKey() (ssh.Signer, error) {
	keyFile := "proxy_id_rsa" // Tên file lưu chìa khóa

	// 1. Thử đọc file chìa khóa cũ
	content, err := os.ReadFile(keyFile)
	if err == nil {
		// Nếu có file -> Đọc và dùng lại
		signer, err := ssh.ParsePrivateKey(content)
		if err != nil {
			return nil, err
		}
		return signer, nil
	}

	// 2. Nếu chưa có file -> Tạo mới
	log.Println("[PROXY] Đang tạo Host Key mới và lưu vào file...")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	// Lưu xuống file để lần sau dùng lại
	keyBytes := x509.MarshalPKCS1PrivateKey(key)
	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: keyBytes,
	}
	file, err := os.Create(keyFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if err := pem.Encode(file, pemBlock); err != nil {
		return nil, err
	}

	// Trả về signer
	return ssh.NewSignerFromKey(key)
}

func HandleConnection(nConn net.Conn, vClient *vault.VaultClient, rbac *RBACService, myVault *store.MiniVault) {
	defer nConn.Close()

	// Cấu hình SSH Server
	config := &ssh.ServerConfig{
		NoClientAuth: true,
	}

	// Dùng hàm lấy Key cố định
	signer, err := getOrCreateHostKey()
	if err != nil {
		log.Printf("Lỗi tải Host Key: %v", err)
		return
	}
	config.AddHostKey(signer)

	// Bắt tay SSH
	sshConn, chans, reqs, err := ssh.NewServerConn(nConn, config)
	if err != nil {
		log.Printf("Lỗi handshake: %v", err)
		return
	}
	defer sshConn.Close()

	go ssh.DiscardRequests(reqs)

	// Xử lý logic kết nối
	inputString := sshConn.User()
	parts := strings.Split(inputString, "+")

	if len(parts) != 2 {
		log.Printf("[PROXY] Lỗi cú pháp từ %s. Yêu cầu: user+ip", nConn.RemoteAddr())
		return
	}

	proxyUser := parts[0]
	targetIP := parts[1]

	log.Printf("[PROXY] User '%s' yêu cầu vào '%s'", proxyUser, targetIP)

	// 1. Kiểm tra RBAC (Quyền truy cập)
	matchedPolicy, allowed := rbac.CheckAccess(proxyUser, targetIP)
	if !allowed || matchedPolicy == nil {
		log.Printf("[BLOCK] User '%s' bị chặn truy cập '%s'", proxyUser, targetIP)
		return
	}

	// 2. Tra cứu thông tin Account từ Mini-Vault
	account, err := myVault.GetAccount(proxyUser, targetIP)
	if err != nil {
		log.Printf("[BLOCK] Không tìm thấy cấu hình tài khoản cho %s vào %s (Lỗi: %v)", proxyUser, targetIP, err)
		return
	}

	// Biến lưu luồng kết nối (Stream)
	var stream io.ReadWriteCloser
	var connectErr error

	// 3. Quyết định cách kết nối dựa trên AuthType
	if account.AuthType == "jit" {
		// --- CÁCH A: Dùng HashiCorp Vault (JIT) ---
		log.Printf("[CONNECT] %s -> %s (Mode: JIT Cert, Role: %s)", proxyUser, targetIP, account.VaultRole)
		
		// [SỬA LỖI Ở ĐÂY] Thêm tham số 200 (width) và 50 (height)
		stream, connectErr = ConnectUsingVault(vClient, targetIP, account.TargetUser, account.VaultRole, 200, 50)

	} else if account.AuthType == "static" {
		// --- CÁCH B: Dùng Mật khẩu tĩnh (Static Password) ---
		
		// [DEBUG] Code chèn thêm để bắt lỗi - ĐÃ THÊM THEO YÊU CẦU
		log.Println("========== DEBUG DIAGNOSTIC ==========")
		log.Printf("-> Đang thử kết nối vào: %s", targetIP)
		log.Printf("-> User lấy từ DB:      '%s'", account.TargetUser)
		//log.Printf("-> Mật khẩu lấy từ DB:  '%s'", account.StaticSecret)
		log.Println("======================================")

		// Kiểm tra an toàn
		if account.TargetUser == "" {
			log.Println("[LỖI CHÍ MẠNG] User đích bị RỖNG! Bạn chưa lưu trường 'Target User' trên Web hoặc Web gửi sai!")
			return
		}

		log.Printf("[CONNECT] %s -> %s (Mode: Static Password)", proxyUser, targetIP)

		clientConfig := &ssh.ClientConfig{
			User: account.TargetUser,
			Auth: []ssh.AuthMethod{
				ssh.Password(account.StaticSecret), 
			},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         10 * time.Second, // Tăng timeout lên 10s để debug
		}

		// Đảm bảo có port
		targetAddr := targetIP
		if !strings.Contains(targetAddr, ":") {
			targetAddr += ":22"
		}

		// Tự tạo kết nối SSH tay
		client, err := ssh.Dial("tcp", targetAddr, clientConfig)
		if err != nil {
			connectErr = err
		} else {
			// Setup Session, PTY như bình thường
			session, _ := client.NewSession()
			modes := ssh.TerminalModes{}
			// Set kích thước màn hình lớn (200x50) để tránh vỡ giao diện Root
			if err := session.RequestPty("xterm", 50, 200, modes); err != nil {
				client.Close()
				connectErr = err
			} else {
				stdin, _ := session.StdinPipe()
				stdout, _ := session.StdoutPipe()
				if err := session.Shell(); err != nil {
					client.Close()
					connectErr = err
				} else {
					stream = &PamSessionWrapper{
						Stdin:   stdin,
						Stdout:  stdout,
						Client:  client,
						Session: session,
					}
				}
			}
		}
	} else {
		log.Printf("[ERROR] Loại xác thực không hỗ trợ: %s", account.AuthType)
		return
	}

	if connectErr != nil {
		log.Printf("[ERROR] Lỗi kết nối máy đích: %v", connectErr)
		return
	}
	defer stream.Close()

	// --- [MỚI] TÍCH HỢP GHI HÌNH (RECORDER) ---
	var finalStream io.ReadWriteCloser = stream

	if matchedPolicy.RecordSession {
		log.Println("[RECORDER] Session recording started...")
		rec, err := recorder.NewSessionRecorder()
		if err != nil {
			log.Printf("[RECORDER] Lỗi khởi tạo recorder: %v", err)
		} else {
			defer rec.Close()
			finalStream = rec.Wrap(stream)
		}
	}

	// Mở kênh dữ liệu SSH về phía Client
	newChannels := <-chans
	if newChannels == nil {
		return
	}

	if newChannels.ChannelType() != "session" {
		newChannels.Reject(ssh.UnknownChannelType, "unknown channel type")
		return
	}
	channel, requests, err := newChannels.Accept()
	if err != nil {
		return
	}

	// Forward dữ liệu 2 chiều
	go func() {
		io.Copy(channel, finalStream) // Target -> Client
		channel.Close()
	}()
	go func() {
		io.Copy(finalStream, channel) // Client -> Target
	}()

	req := <-requests
	if req != nil {
		req.Reply(true, nil)
	}

	select {}
}
