package nat

import (
	"net"
	"testing"
	"time"

	"github.com/keminar/anyproxy/utils/conf"
)

func TestForwardAdmissionRejectsBeforeForwarding(t *testing.T) {
	previous := ForwardAdmission
	t.Cleanup(func() { ForwardAdmission = previous })
	called := false
	ForwardAdmission = func(ip net.IP) bool {
		called = true
		return false
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// 不设置 RouterConfig/Hub：拒绝必须发生在共享白名单和后续建路之前。
	handleForward(server, conf.ServerForward{})
	if !called {
		t.Fatal("raw TCP admission was bypassed")
	}
	client.SetReadDeadline(time.Now().Add(time.Second))
	var data [1]byte
	if _, err := client.Read(data[:]); err == nil {
		t.Fatal("rejected connection remained open")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("rejected connection was not closed")
	}
}

func TestForwardAdmissionOptional(t *testing.T) {
	previous := ForwardAdmission
	t.Cleanup(func() { ForwardAdmission = previous })
	ForwardAdmission = nil
	if !forwardAdmissionAllowed(&net.TCPAddr{IP: net.ParseIP("203.0.113.1")}) {
		t.Fatal("nil hook changed standalone behavior")
	}
	ForwardAdmission = func(net.IP) bool { return true }
	if forwardAdmissionAllowed(nil) {
		t.Fatal("unknown TCP source accepted")
	}
}
