package zookeeper

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/go-zookeeper/zk"
	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

const (
	zkProtocolVersion int32 = 0
	zkOpGetChildren2  int32 = 12
	zkOpClose         int32 = -11
	zkErrOK           int32 = 0
	zkErrNoAuth       int32 = -102
	zkErrSessionExp   int32 = -112
	zkErrAuthFailed   int32 = -115
	zkMaxFrameBytes         = 4 * 1024 * 1024
)

type zkSession interface {
	Children(path string) ([]string, error)
	Close()
}

type wireZKSession struct {
	ctx  context.Context
	conn *netutil.ContextConn
	xid  int32
}

func (s *wireZKSession) Children(path string) ([]string, error) {
	s.xid++
	reqXid := s.xid
	req := encodeGetChildren2Request(reqXid, path)
	if _, err := s.conn.Write(req); err != nil {
		return nil, err
	}

	for {
		frame, err := readZKFrame(s.conn)
		if err != nil {
			return nil, err
		}
		if len(frame) < 16 {
			return nil, io.ErrUnexpectedEOF
		}
		xid := int32(binary.BigEndian.Uint32(frame[0:4]))
		// 跳过服务端异步通知帧 (xid == -1/-2)
		if xid < 0 {
			continue
		}
		if xid != reqXid {
			return nil, fmt.Errorf("unexpected zookeeper xid: got %d want %d", xid, reqXid)
		}
		errCode := int32(binary.BigEndian.Uint32(frame[12:16]))
		switch errCode {
		case zkErrOK:
			return decodeStringArray(frame[16:])
		case zkErrNoAuth:
			return nil, zk.ErrNoAuth
		case zkErrAuthFailed:
			return nil, zk.ErrAuthFailed
		case zkErrSessionExp:
			return nil, zk.ErrSessionExpired
		default:
			return nil, mapZKCodeError(errCode)
		}
	}
}

func (s *wireZKSession) Close() {
	if s.conn == nil {
		return
	}
	if s.ctx == nil || s.ctx.Err() == nil {
		s.xid++
		_, _ = s.conn.Write(encodeCloseRequest(s.xid))
	}
	_ = s.conn.Close()
}

type zkCodeError int32

func (e zkCodeError) Error() string {
	return fmt.Sprintf("zookeeper error code %d", int32(e))
}

func mapZKCodeError(code int32) error {
	return zkCodeError(code)
}

var openZookeeper = defaultOpenZookeeper

func defaultOpenZookeeper(ctx context.Context, target strategy.Target, timeout time.Duration) (zkSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cc, err := netutil.DialTCP(ctx, netutil.TargetAddr(target))
	if err != nil {
		return nil, err
	}

	sessionTimeoutMs := int32(5000)
	if timeout > 0 {
		ms := int32(timeout / time.Millisecond)
		if ms < 1 {
			ms = 1
		}
		sessionTimeoutMs = ms
	}

	if _, err := cc.Write(encodeConnectRequest(sessionTimeoutMs)); err != nil {
		_ = cc.Close()
		return nil, netutil.ContextError(ctx, err)
	}

	respFrame, err := readZKFrame(cc)
	if err != nil {
		_ = cc.Close()
		return nil, netutil.ContextError(ctx, err)
	}
	if len(respFrame) < 16 {
		_ = cc.Close()
		return nil, io.ErrUnexpectedEOF
	}
	sessionID := int64(binary.BigEndian.Uint64(respFrame[8:16]))
	if sessionID == 0 {
		_ = cc.Close()
		return nil, zk.ErrSessionExpired
	}

	return &wireZKSession{ctx: ctx, conn: cc}, nil
}

type UnauthorizedChecker struct {
	check func(context.Context, strategy.Target) error
}

func NewUnauthorizedChecker(check func(context.Context, strategy.Target) error) UnauthorizedChecker {
	if check == nil {
		check = checkUnauthorizedOnce
	}
	return UnauthorizedChecker{check: check}
}

func (c UnauthorizedChecker) CheckUnauthorizedOnce(ctx context.Context, target strategy.Target) registrybridge.Attempt {
	if err := c.check(ctx, target); err != nil {
		code := classifyZookeeperUnauthorizedFailure(err)
		if code == result.ErrorCodeAuthentication {
			// 目标要求认证或无 ACL 权限，属于正常未命中，Error/ErrorCode 留空以便继续后续检查。
			return registrybridge.Attempt{Result: result.Attempt{
				FindingType: result.FindingTypeUnauthorizedAccess,
			}}
		}
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   code,
			FindingType: result.FindingTypeUnauthorizedAccess,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Evidence:    "root children readable without authentication",
		FindingType: result.FindingTypeUnauthorizedAccess,
	}}
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

func checkUnauthorizedOnce(ctx context.Context, target strategy.Target) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	client, err := openZookeeper(ctx, target, netutil.TimeoutFromContext(ctx))
	if err != nil {
		return netutil.ContextError(ctx, err)
	}
	stopWatch := netutil.WatchContextClose(ctx, closerFunc(func() error {
		client.Close()
		return nil
	}))
	defer func() {
		client.Close()
		stopWatch()
	}()

	if _, err := client.Children("/"); err != nil {
		if isExplicitZKAuthFailure(err) && ctx.Err() == nil {
			return err
		}
		return netutil.ContextError(ctx, err)
	}
	return nil
}

func encodeConnectRequest(timeoutMs int32) []byte {
	// 4B len + 4B protocolVersion + 8B lastZxid + 4B timeout + 8B sessionID + 4B passwdLen(16) + 16B passwd
	const payloadLen = 44
	buf := make([]byte, 4+payloadLen)
	binary.BigEndian.PutUint32(buf[0:4], payloadLen)
	binary.BigEndian.PutUint32(buf[4:8], uint32(zkProtocolVersion))
	binary.BigEndian.PutUint64(buf[8:16], 0)
	binary.BigEndian.PutUint32(buf[16:20], uint32(timeoutMs))
	binary.BigEndian.PutUint64(buf[20:28], 0)
	binary.BigEndian.PutUint32(buf[28:32], 16)
	return buf
}

func encodeGetChildren2Request(xid int32, path string) []byte {
	payloadLen := 4 + 4 + 4 + len(path) + 1
	buf := make([]byte, 4+payloadLen)
	binary.BigEndian.PutUint32(buf[0:4], uint32(payloadLen))
	binary.BigEndian.PutUint32(buf[4:8], uint32(xid))
	binary.BigEndian.PutUint32(buf[8:12], uint32(zkOpGetChildren2))
	binary.BigEndian.PutUint32(buf[12:16], uint32(len(path)))
	copy(buf[16:16+len(path)], path)
	buf[16+len(path)] = 0 // watch=false
	return buf
}

func encodeCloseRequest(xid int32) []byte {
	buf := make([]byte, 12)
	op := zkOpClose
	binary.BigEndian.PutUint32(buf[0:4], 8)
	binary.BigEndian.PutUint32(buf[4:8], uint32(xid))
	binary.BigEndian.PutUint32(buf[8:12], uint32(op))
	return buf
}

func readZKFrame(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	frameLen := int(int32(binary.BigEndian.Uint32(lenBuf[:])))
	if frameLen <= 0 || frameLen > zkMaxFrameBytes {
		return nil, fmt.Errorf("invalid zookeeper frame length %d", frameLen)
	}
	buf := make([]byte, frameLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func decodeStringArray(payload []byte) ([]string, error) {
	if len(payload) < 4 {
		return nil, io.ErrUnexpectedEOF
	}
	count := int(int32(binary.BigEndian.Uint32(payload[0:4])))
	if count == -1 {
		return nil, nil // Jute null vector
	}
	// Every element needs at least its four-byte length. Validate the wire
	// count before allocating: the frame size alone does not bound capacity.
	if count < 0 || count > (len(payload)-4)/4 {
		return nil, fmt.Errorf("invalid zookeeper children count %d for %d bytes", count, len(payload))
	}
	pos := 4
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		if pos+4 > len(payload) {
			return nil, io.ErrUnexpectedEOF
		}
		strLen := int(int32(binary.BigEndian.Uint32(payload[pos : pos+4])))
		pos += 4
		if strLen < 0 || strLen > len(payload)-pos {
			return nil, io.ErrUnexpectedEOF
		}
		out = append(out, string(payload[pos:pos+strLen]))
		pos += strLen
	}
	return out, nil
}

func isExplicitZKAuthFailure(err error) bool {
	return errors.Is(err, zk.ErrNoAuth) || errors.Is(err, zk.ErrAuthFailed)
}

func classifyZookeeperUnauthorizedFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if isExplicitZKAuthFailure(err) {
		return result.ErrorCodeAuthentication
	}
	if code, ok := netutil.ClassifyContextError(err); ok {
		return code
	}
	if isZookeeperTimeoutError(err) {
		return result.ErrorCodeTimeout
	}
	if isZookeeperConnectionError(err) {
		return result.ErrorCodeConnection
	}
	return result.ErrorCodeInsufficientConfirmation
}

func isZookeeperTimeoutError(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "timeout") || strings.Contains(text, "timed out")
}

func isZookeeperConnectionError(err error) bool {
	if errors.Is(err, zk.ErrConnectionClosed) || errors.Is(err, zk.ErrClosing) || errors.Is(err, zk.ErrNoServer) || errors.Is(err, zk.ErrSessionExpired) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && !netErr.Timeout() {
		return true
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "dial"),
		strings.Contains(text, "connect"),
		strings.Contains(text, "connection"),
		strings.Contains(text, "refused"),
		strings.Contains(text, "reset by peer"),
		strings.Contains(text, "broken pipe"),
		strings.Contains(text, "no route"),
		strings.Contains(text, "closed"),
		strings.Contains(text, "eof"):
		return true
	default:
		return false
	}
}
