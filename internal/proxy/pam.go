package proxy

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Entidi89/ssh_proxy1/internal/vault"
	"golang.org/x/crypto/ssh"
)

type PamSessionWrapper struct {
	Stdin   io.WriteCloser
	Stdout  io.Reader
	Client  *ssh.Client
	Session *ssh.Session
}

func (p *PamSessionWrapper) Read(b []byte) (int, error)  { return p.Stdout.Read(b) }
func (p *PamSessionWrapper) Write(b []byte) (int, error) { return p.Stdin.Write(b) }
func (p *PamSessionWrapper) Close() error {
	p.Session.Close()
	p.Client.Close()
	return nil
}

// [ĐÃ SỬA] Thêm tham số width (Columns) và height (Rows) vào hàm
func ConnectUsingVault(v *vault.VaultClient, targetAddr, targetUser, roleName string, width, height int) (io.ReadWriteCloser, error) {
	// 1. Sinh khóa RSA
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("sinh key lỗi: %v", err)
	}

	signerFromKey, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		return nil, err
	}

	pubKey, err := ssh.NewPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, err
	}

	// 2. Xin chữ ký Vault
	signedCert, err := v.SignSSHKey(ssh.MarshalAuthorizedKey(pubKey), roleName, targetUser)
	if err != nil {
		return nil, fmt.Errorf("Vault từ chối: %v", err)
	}

	// 3. Parse Cert
	certKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(signedCert))
	if err != nil {
		return nil, err
	}
	cert := certKey.(*ssh.Certificate)

	certSigner, err := ssh.NewCertSigner(cert, signerFromKey)
	if err != nil {
		return nil, err
	}

	// 4. Kết nối SSH
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":22"
	}

	clientConfig := &ssh.ClientConfig{
		User:            targetUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}

	client, err := ssh.Dial("tcp", targetAddr, clientConfig)
	if err != nil {
		return nil, err
	}

	session, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, err
	}

	// [QUAN TRỌNG] Request PTY với kích thước ĐỘNG (Dynamic)
	// Truyền width, height thật vào đây thay vì số chết 80, 40
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,     // Bật echo
		ssh.TTY_OP_ISPEED: 14400, // Tốc độ input
		ssh.TTY_OP_OSPEED: 14400, // Tốc độ output
	}

	// Lưu ý: RequestPty(term, height(rows), width(cols), modes)
	if err := session.RequestPty("xterm-256color", height, width, modes); err != nil {
		session.Close()
		client.Close()
		return nil, fmt.Errorf("lỗi RequestPty: %v", err)
	}

	stdin, _ := session.StdinPipe()
	stdout, _ := session.StdoutPipe()

	if err := session.Shell(); err != nil {
		session.Close()
		client.Close()
		return nil, err
	}

	return &PamSessionWrapper{Stdin: stdin, Stdout: stdout, Client: client, Session: session}, nil
}
