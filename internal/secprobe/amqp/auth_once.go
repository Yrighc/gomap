package amqp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"

	amqp091 "github.com/rabbitmq/amqp091-go"
	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type amqpClient interface {
	Channel() (amqpChannel, error)
	Close() error
}

type amqpChannel interface {
	Close() error
}

type amqpConnection struct {
	conn     *amqp091.Connection
	closeRaw func()
}

func (c *amqpConnection) Channel() (amqpChannel, error) {
	return c.conn.Channel()
}

func (c *amqpConnection) Close() error {
	var err error
	if c.conn != nil {
		// 先关闭底层受 context 绑定的连接可确保 amqp091 reader 立即退出而不阻塞在 Close 握手。
		if c.closeRaw != nil {
			c.closeRaw()
		}
		err = c.conn.Close()
	} else if c.closeRaw != nil {
		c.closeRaw()
	}
	return err
}

var dialAMQP = defaultDialAMQP

type Authenticator struct {
	auth func(context.Context, strategy.Target, strategy.Credential) error
}

func NewAuthenticator(auth func(context.Context, strategy.Target, strategy.Credential) error) Authenticator {
	if auth == nil {
		auth = authWithCredential
	}
	return Authenticator{auth: auth}
}

func (a Authenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	if err := a.auth(ctx, target, cred); err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifyAMQPFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "AMQP authentication succeeded and channel opened",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

func authWithCredential(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	client, err := dialAMQP(ctx, buildAMQPURL(target, cred))
	if err != nil {
		if !isExplicitAMQPAuthFailure(err) {
			return netutil.ContextError(ctx, err)
		}
		return err
	}
	defer func() { _ = client.Close() }()

	channel, err := client.Channel()
	closeAMQPChannel(channel)
	if err != nil {
		if !isExplicitAMQPAuthFailure(err) {
			return netutil.ContextError(ctx, err)
		}
		return err
	}
	return nil
}

func buildAMQPURL(target strategy.Target, cred strategy.Credential) string {
	scheme := "amqp"
	if target.Port == 5671 || strings.EqualFold(target.Protocol, "amqps") {
		scheme = "amqps"
	}
	return (&url.URL{
		Scheme: scheme,
		User:   url.UserPassword(cred.Username, cred.Password),
		Host:   net.JoinHostPort(netutil.TargetHost(target), strconv.Itoa(target.Port)),
		Path:   "/",
	}).String()
}

func defaultDialAMQP(ctx context.Context, rawURL string) (amqpClient, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host := amqpHost(rawURL)

	var (
		mu    sync.Mutex
		conns []*netutil.ContextConn
	)
	closeAll := func() {
		mu.Lock()
		list := append([]*netutil.ContextConn(nil), conns...)
		conns = nil
		mu.Unlock()
		for _, cc := range list {
			_ = cc.Close()
		}
	}

	config := amqp091.Config{
		Heartbeat: netutil.TimeoutFromContext(ctx),
		Dial: func(_ string, addr string) (net.Conn, error) {
			cc, err := netutil.DialTCP(ctx, addr)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			conns = append(conns, cc)
			mu.Unlock()
			return cc, nil
		},
	}
	if strings.HasPrefix(rawURL, "amqps://") {
		config.TLSClientConfig = &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
		}
	}

	conn, err := amqp091.DialConfig(rawURL, config)
	if err != nil {
		closeAll()
		return nil, err
	}
	return &amqpConnection{conn: conn, closeRaw: closeAll}, nil
}

func isExplicitAMQPAuthFailure(err error) bool {
	var amqpErr *amqp091.Error
	if errors.As(err, &amqpErr) && amqpErr.Code == 403 {
		return true
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "access_refused") || strings.Contains(text, "login was refused")
}

func classifyAMQPFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if code, ok := netutil.ClassifyContextError(err); ok {
		return code
	}

	var amqpErr *amqp091.Error
	if errors.As(err, &amqpErr) {
		switch amqpErr.Code {
		case 403:
			return result.ErrorCodeAuthentication
		case 504:
			return result.ErrorCodeConnection
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "access_refused"), strings.Contains(text, "login was refused"), strings.Contains(text, "authentication"), strings.Contains(text, "unauthorized"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "tls"), strings.Contains(text, "handshake"), strings.Contains(text, "refused"), strings.Contains(text, "reset by peer"), strings.Contains(text, "no route"), strings.Contains(text, "channel_error"), strings.Contains(text, "channel.open"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}

func closeAMQPChannel(ch amqpChannel) {
	if ch == nil {
		return
	}
	_ = ch.Close()
}

func amqpHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}
