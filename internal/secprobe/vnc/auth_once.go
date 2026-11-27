package vnc

import (
	"context"
	"crypto/des"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

const (
	rfbMessageLength    = 12
	securityTypeNone    = 1
	securityTypeVNCAuth = 2

	vncAuthOK     = 0
	vncAuthFailed = 1
)

type rfbVersion struct {
	major int
	minor int
}

var errVNCAuthenticationFailed = errors.New("vnc authentication failed")

var dialContext = func(ctx context.Context, _ string, address string) (net.Conn, error) {
	return netutil.DialTCP(ctx, address)
}

type Authenticator struct {
	login func(context.Context, strategy.Target, strategy.Credential) error
}

func NewAuthenticator(login func(context.Context, strategy.Target, strategy.Credential) error) Authenticator {
	if login == nil {
		login = loginOnce
	}
	return Authenticator{login: login}
}

func (a Authenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	if err := a.login(ctx, target, cred); err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifyVNCFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "VNC authentication succeeded",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

func loginOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return probeCredential(ctx, netutil.TargetAddr(target), cred.Password)
}

func probeCredential(ctx context.Context, address string, password string) error {
	rawConn, err := dialContext(ctx, "tcp", address)
	if err != nil {
		return netutil.ContextError(ctx, err)
	}
	var conn net.Conn
	if cc, ok := rawConn.(*netutil.ContextConn); ok {
		conn = cc
	} else {
		conn = netutil.BindConn(ctx, rawConn)
	}
	defer func() { _ = conn.Close() }()

	version, err := negotiateProtocolVersion(conn)
	if err != nil {
		return netutil.ContextError(ctx, err)
	}
	if _, err := readSecuritySelection(conn, version); err != nil {
		return netutil.ContextError(ctx, err)
	}
	if err := performPasswordAuth(conn, password); err != nil {
		return netutil.ContextError(ctx, err)
	}
	if err := readAuthStatus(conn, version); err != nil {
		if errors.Is(err, errVNCAuthenticationFailed) && ctx.Err() == nil {
			return err
		}
		return netutil.ContextError(ctx, err)
	}
	return nil
}

func negotiateProtocolVersion(conn net.Conn) (rfbVersion, error) {
	buf := make([]byte, rfbMessageLength)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return rfbVersion{}, err
	}

	version, err := parseProtocolVersion(buf)
	if err != nil {
		return rfbVersion{}, err
	}

	supported, err := supportedProtocolVersion(version)
	if err != nil {
		return rfbVersion{}, err
	}

	if _, err := conn.Write([]byte(formatProtocolVersion(supported))); err != nil {
		return rfbVersion{}, err
	}
	return supported, nil
}

func parseProtocolVersion(msg []byte) (rfbVersion, error) {
	var version rfbVersion
	if len(msg) < rfbMessageLength {
		return rfbVersion{}, fmt.Errorf("protocol version message too short")
	}
	if _, err := fmt.Sscanf(string(msg), "RFB %03d.%03d\n", &version.major, &version.minor); err != nil {
		return rfbVersion{}, fmt.Errorf("parse protocol version: %w", err)
	}
	return version, nil
}

func supportedProtocolVersion(version rfbVersion) (rfbVersion, error) {
	if version.major != 3 {
		return rfbVersion{}, fmt.Errorf("unsupported rfb version %d.%d", version.major, version.minor)
	}
	switch version.minor {
	case 3, 7, 8:
		return version, nil
	default:
		return rfbVersion{}, fmt.Errorf("unsupported rfb version 3.%d", version.minor)
	}
}

func formatProtocolVersion(version rfbVersion) string {
	return fmt.Sprintf("RFB %03d.%03d\n", version.major, version.minor)
}

func readSecuritySelection(conn net.Conn, version rfbVersion) (uint8, error) {
	if version.minor == 3 {
		return readSecurityType33(conn)
	}
	return readSecurityTypes37Plus(conn)
}

func readSecurityType33(conn net.Conn) (uint8, error) {
	var securityType uint32
	if err := binary.Read(conn, binary.BigEndian, &securityType); err != nil {
		return 0, err
	}
	if securityType == 0 {
		return 0, errors.New("vnc server reported no security type")
	}
	if securityType != securityTypeVNCAuth {
		return 0, fmt.Errorf("no supported security type: %d", securityType)
	}
	return uint8(securityType), nil
}

func readSecurityTypes37Plus(conn net.Conn) (uint8, error) {
	var count uint8
	if err := binary.Read(conn, binary.BigEndian, &count); err != nil {
		return 0, err
	}
	if count == 0 {
		reason, err := readFailureReason(conn)
		if err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("vnc server reported no security types: %s", reason)
	}

	types := make([]byte, count)
	if _, err := io.ReadFull(conn, types); err != nil {
		return 0, err
	}

	for _, securityType := range types {
		if securityType != securityTypeVNCAuth {
			continue
		}
		if err := binary.Write(conn, binary.BigEndian, securityType); err != nil {
			return 0, err
		}
		return securityType, nil
	}

	return 0, fmt.Errorf("no supported security type: %v", types)
}

func performPasswordAuth(conn net.Conn, password string) error {
	challenge := make([]byte, 16)
	if _, err := io.ReadFull(conn, challenge); err != nil {
		return err
	}

	response, err := encryptResponse(password, challenge)
	if err != nil {
		return err
	}
	_, err = conn.Write(response)
	return err
}

func encryptResponse(password string, challenge []byte) ([]byte, error) {
	if len(challenge) != 16 {
		return nil, fmt.Errorf("unexpected challenge length %d", len(challenge))
	}

	block, err := des.NewCipher(vncPasswordKey(password))
	if err != nil {
		return nil, err
	}

	response := make([]byte, len(challenge))
	block.Encrypt(response[:8], challenge[:8])
	block.Encrypt(response[8:], challenge[8:])
	return response, nil
}

func vncPasswordKey(password string) []byte {
	key := make([]byte, 8)
	for i := 0; i < len(password) && i < len(key); i++ {
		key[i] = reverseBits(password[i])
	}
	return key
}

func reverseBits(b byte) byte {
	var reversed byte
	for i := 0; i < 8; i++ {
		reversed <<= 1
		reversed |= b & 1
		b >>= 1
	}
	return reversed
}

func readAuthStatus(conn net.Conn, version rfbVersion) error {
	var status uint32
	if err := binary.Read(conn, binary.BigEndian, &status); err != nil {
		return err
	}

	switch status {
	case vncAuthOK:
		return nil
	case vncAuthFailed:
		reason := "authentication failed"
		if version.minor >= 8 {
			if detail, err := readFailureReason(conn); err == nil && detail != "" {
				reason = detail
			}
		}
		return fmt.Errorf("%w: %s", errVNCAuthenticationFailed, reason)
	default:
		return fmt.Errorf("authentication status %d", status)
	}
}

func readFailureReason(conn net.Conn) (string, error) {
	var length uint32
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		return "", err
	}
	if length == 0 {
		return "", nil
	}

	buf := make([]byte, length)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func classifyVNCFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if code, ok := netutil.ClassifyContextError(err); ok {
		return code
	}
	if errors.Is(err, errVNCAuthenticationFailed) {
		return result.ErrorCodeAuthentication
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "authentication failed"),
		strings.Contains(text, "invalid password"),
		strings.Contains(text, "bad password"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"),
		strings.Contains(text, "connect"),
		strings.Contains(text, "connection"),
		strings.Contains(text, "refused"),
		strings.Contains(text, "reset by peer"),
		strings.Contains(text, "broken pipe"),
		strings.Contains(text, "no route"),
		strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
