package recorder

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
)

// LogEvent: Cấu trúc 1 dòng log (giống phụ đề phim)
type LogEvent struct {
	Type string `json:"type"` // "stdout" hoặc "stdin"
	Time int64  `json:"ts"`   // Timestamp (mili giây)
	Data string `json:"v"`    // Dữ liệu đã mã hóa Base64
}

// SessionRecorder: Bộ máy quay phim
type SessionRecorder struct {
	file      *os.File
	startTime time.Time
}

// NewSessionRecorder: Bấm máy quay
func NewSessionRecorder() (*SessionRecorder, error) {
	// 1. Tạo thư mục sessions nếu chưa có
	dir := "sessions"
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		os.MkdirAll(dir, 0755)
	}

	// 2. Tạo tên file duy nhất (session-uuid.jsonl)
	filename := fmt.Sprintf("session-%s.jsonl", uuid.New().String())
	path := filepath.Join(dir, filename)

	// 3. Mở file để ghi
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}

	fmt.Printf("[RECORDER] Session recording saved to: %s\n", path)

	return &SessionRecorder{
		file:      f,
		startTime: time.Now(),
	}, nil
}

// Close: Đóng máy quay
func (r *SessionRecorder) Close() error {
	return r.file.Close()
}

// Wrap: Bọc kết nối gốc bằng lớp ghi hình
func (r *SessionRecorder) Wrap(original io.ReadWriteCloser) io.ReadWriteCloser {
	return &WrappedConn{
		original: original,
		recorder: r,
	}
}

// --- CẤU TRÚC BỌC KẾT NỐI (MIDDLEWARE) ---

type WrappedConn struct {
	original io.ReadWriteCloser
	recorder *SessionRecorder
}

// [ĐÃ SỬA] Hàm Read: Nhận dữ liệu từ Server (Màn hình output)
// Đây là nơi CHÍNH XÁC để ghi hình những gì hiện ra mắt người dùng
func (w *WrappedConn) Read(p []byte) (n int, err error) {
	n, err = w.original.Read(p)
	if n > 0 {
		// QUAN TRỌNG: Ghi lại dữ liệu server trả về (kết quả lệnh ls, ping...)
		w.recorder.writeLog("stdout", p[:n])
	}
	return
}

// [ĐÃ SỬA] Hàm Write: Gửi dữ liệu từ Client đi (Bàn phím)
// Không cần ghi ở đây nữa vì Server sẽ echo lại vào hàm Read
func (w *WrappedConn) Write(p []byte) (n int, err error) {
	// Chỉ chuyển tiếp dữ liệu, không ghi log để tránh bị lặp
	return w.original.Write(p)
}

// Close: Đóng kết nối
func (w *WrappedConn) Close() error {
	return w.original.Close()
}

// Hàm ghi log xuống file JSONL
func (r *SessionRecorder) writeLog(eventType string, data []byte) {
	// Tính thời gian từ lúc bắt đầu
	duration := time.Since(r.startTime).Milliseconds()

	event := LogEvent{
		Type: eventType,
		Time: duration,
		Data: base64.StdEncoding.EncodeToString(data), // Mã hóa để không lỗi ký tự lạ
	}

	// Chuyển sang JSON và ghi xuống dòng
	bytes, _ := json.Marshal(event)
	r.file.Write(bytes)
	r.file.WriteString("\n")
}
