package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
	"unsafe"

	"github.com/keminar/anyproxy/proto"
	"golang.org/x/sys/windows"
)

// The launcher opts in. Keep this off the proxy, broker and pprof muxes.
func startRouteTest() {
	path := os.Getenv("ANYPROXY_ROUTE_TEST_FILE")
	if path == "" {
		return
	}
	if err := serveRouteTest(path, os.Getenv("ANYPROXY_ROUTE_TEST_SERVICE") == "1"); err != nil {
		log.Println("route test unavailable:", err)
	}
}

func serveRouteTest(path string, service bool) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen on loopback: %w", err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	port := listener.Addr().(*net.TCPAddr).Port
	descriptor := []byte(fmt.Sprintf("%d %s\n", port, hex.EncodeToString(key)))
	if err := publishRouteTest(path, descriptor, service); err != nil {
		listener.Close()
		return fmt.Errorf("publish loopback endpoint: %w", err)
	}

	mux := http.NewServeMux()
	// Bound process-wide DNS concurrency even if a local client retries.
	active := make(chan struct{}, 2)
	mux.HandleFunc("POST /route-test/v1", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		nonce := r.Header.Get("X-Route-Nonce")
		rawNonce, err := hex.DecodeString(nonce)
		tag, tagErr := hex.DecodeString(r.Header.Get("X-Route-Request"))
		if err != nil || tagErr != nil || len(rawNonce) != 16 || len(target) > 512 ||
			!hmac.Equal(tag, routeTestMAC(key, "request", nonce, []byte(target))) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2500*time.Millisecond)
		defer cancel()
		data, err := json.Marshal(proto.PreviewRoute(ctx, target))
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Route-Response", hex.EncodeToString(routeTestMAC(key, "response", nonce, data)))
		_, _ = w.Write(data)
	})
	server := &http.Server{
		Handler: mux, ReadHeaderTimeout: time.Second, ReadTimeout: time.Second,
		WriteTimeout: 4 * time.Second, IdleTimeout: time.Second, MaxHeaderBytes: 4096,
	}
	go func() {
		if err := server.Serve(listener); err != nil {
			log.Println("route test stopped:", err)
		}
	}()
	return nil
}

func routeTestMAC(key []byte, direction, nonce string, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("anyproxy-route-test/v1\n" + direction + "\n" + nonce + "\n"))
	mac.Write(body)
	return mac.Sum(nil)
}

// Publish the token under an ACL before writing it. The SCM path uses the
// registration's readers, while a desktop instance restricts it to its user.
func publishRouteTest(path string, data []byte, service bool) error {
	var descriptor *windows.SECURITY_DESCRIPTOR
	var err error
	if service {
		statePath := filepath.Join(filepath.Dir(path), "state.json")
		descriptor, err = windows.GetNamedSecurityInfo(statePath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	} else {
		var user *windows.Tokenuser
		user, err = windows.GetCurrentProcessToken().GetTokenUser()
		if err == nil {
			descriptor, err = windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.User.Sid.String() + ")")
		}
	}
	if err != nil {
		return fmt.Errorf("read endpoint ACL: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("endpoint ACL must have a DACL")
	}
	// Prevent a broader parent directory ACL from adding inherited access.
	if err := descriptor.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return fmt.Errorf("protect endpoint ACL: %w", err)
	}
	tmp := path + "." + strconv.Itoa(os.Getpid())
	name, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return fmt.Errorf("encode endpoint path: %w", err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fmt.Errorf("create protected endpoint: %w", err)
	}
	defer os.Remove(tmp)
	file := os.NewFile(uintptr(handle), tmp)
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("write endpoint: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close endpoint: %w", closeErr)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("publish endpoint: %w", err)
	}
	return nil
}
