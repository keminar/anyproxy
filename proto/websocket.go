package proto

import (
	"bytes"
	"io"
	"log"

	"github.com/keminar/anyproxy/config"
	"github.com/keminar/anyproxy/nat"
	"github.com/keminar/anyproxy/proto/http"
	"github.com/keminar/anyproxy/utils/trace"
)

// 转发实体
type wsTunnel struct {
	req    *Request
	header http.Header

	readSize  int64
	writeSize int64

	buffer *bytes.Buffer
}

// newTunnel 实例
func newWsTunnel(req *Request, header http.Header) *wsTunnel {
	s := &wsTunnel{
		req:    req,
		header: header,
		buffer: new(bytes.Buffer),
	}
	return s
}

// transfer 交换数据
func (s *wsTunnel) transfer() bool {
	if config.DebugLevel >= config.LevelLong {
		log.Println(trace.ID(s.req.ID), "websocket transfer start")
	}

	// 一次取一份快照, 而不是分别读两个全局量: 后者除了和测试装配/还原构成 data race,
	// 还可能读成"新 hub 配旧 bridge"。
	hub, bridge := nat.ServerHubAndBridge()
	if hub == nil || bridge == nil {
		log.Println(trace.ID(s.req.ID), "websocket server hub not ready")
		return false
	}
	c := hub.GetClient(s.header)
	if c == nil {
		// 走旧转发
		log.Println(trace.ID(s.req.ID), "websocket subscribe not found")
		return false
	}
	b := bridge.Register(c, s.req.ID, nat.ConnHTTP, s.req.conn)
	defer func() {
		b.Unregister()
	}()

	// 发送创建连接请求
	if err := b.Open(""); err != nil {
		// The bridge may already own/close req.conn during concurrent client
		// teardown, so ordinary forwarding can no longer safely reuse it.
		log.Println(trace.ID(s.req.ID), "websocket bridge open:", err)
		return true
	}
	var err error
	done := make(chan struct{})

	//发送请求给websocket
	go func() {
		defer close(done)
		if _, writeErr := b.Write([]byte(s.buffer.String())); writeErr != nil {
			s.logCopyErr("request header->websocket", writeErr)
			s.req.conn.Close()
			return
		}
		var upErr error
		s.readSize, upErr = b.CopyBuffer(b, s.req.reader, "request")
		s.logCopyErr("request->websocket", upErr)
		if config.DebugLevel >= config.LevelDebug {
			log.Println(trace.ID(s.req.ID), "request body size", s.readSize)
		}
		if closeErr := b.CloseWrite(); closeErr != nil {
			s.logCopyErr("request close->websocket", closeErr)
		}
	}()
	//取返回结果写入请求端
	s.writeSize, err = b.WritePump()
	s.logCopyErr("websocket->request", err)

	<-done
	// 不管是不是正常结束，只要server结束了，函数就会返回，然后底层会自动断开与client的连接
	if config.DebugLevel >= config.LevelDebug {
		log.Println(trace.ID(s.req.ID), "websocket transfer finished, response size", s.writeSize)
	}
	return true
}

func (s *wsTunnel) logCopyErr(name string, err error) {
	if err == nil {
		return
	}
	if config.DebugLevel >= config.LevelLong {
		log.Println(trace.ID(s.req.ID), name, err.Error())
	} else if err != io.EOF {
		log.Println(trace.ID(s.req.ID), name, err.Error())
	}
}
