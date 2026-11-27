package snmp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

const sysDescrOID = ".1.3.6.1.2.1.1.1.0"

type snmpClient interface {
	Connect() error
	Get(oids []string) (string, error)
	Close() error
}

type goSNMPClient struct {
	client    *gosnmp.GoSNMP
	closeOnce sync.Once
	closeErr  error
}

func (c *goSNMPClient) Connect() error { return c.client.Connect() }

func (c *goSNMPClient) Close() error {
	c.closeOnce.Do(func() {
		if c.client.Conn != nil {
			c.closeErr = c.client.Conn.Close()
		}
	})
	return c.closeErr
}

func (c *goSNMPClient) Get(oids []string) (string, error) {
	packet, err := c.client.Get(oids)
	if err != nil {
		return "", err
	}

	oid := ""
	if len(oids) > 0 {
		oid = oids[0]
	}
	if err := validateSNMPResponse(packet, oid); err != nil {
		return "", err
	}
	return fmt.Sprint(packet.Variables[0].Value), nil
}

var openSNMP = func(ctx context.Context, target strategy.Target, community string, timeout time.Duration) (snmpClient, error) {
	client := &gosnmp.GoSNMP{
		Target:    netutil.TargetHost(target),
		Port:      uint16(target.Port),
		Community: community,
		Version:   gosnmp.Version2c,
		Context:   ctx,
		Timeout:   timeout,
		Retries:   0,
	}
	return &goSNMPClient{client: client}, nil
}

type Authenticator struct {
	auth func(context.Context, strategy.Target, strategy.Credential) error
}

func NewAuthenticator(auth func(context.Context, strategy.Target, strategy.Credential) error) Authenticator {
	if auth == nil {
		auth = authenticateOnce
	}
	return Authenticator{auth: auth}
}

func (a Authenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	if err := a.auth(ctx, target, cred); err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifySNMPFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	return registrybridge.Attempt{Result: result.Attempt{
		Success:     true,
		Username:    cred.Username,
		Password:    cred.Password,
		Evidence:    "SNMP v2c community succeeded",
		FindingType: result.FindingTypeCredentialValid,
	}}
}

func authenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	timeout := netutil.TimeoutFromContext(ctx)
	if timeout == 0 {
		// gosnmp 将 Timeout=0 解释为立即到期；仅在调用方未设置 deadline 时使用其默认单次值。
		timeout = 2 * time.Second
	}

	client, err := openSNMP(ctx, target, cred.Password, timeout)
	if err != nil {
		return netutil.ContextError(ctx, err)
	}
	if err := client.Connect(); err != nil {
		_ = client.Close()
		return netutil.ContextError(ctx, err)
	}
	stopWatch := netutil.WatchContextClose(ctx, client)
	defer func() {
		_ = client.Close()
		stopWatch()
	}()

	if _, err := client.Get([]string{sysDescrOID}); err != nil {
		if !isExplicitSNMPAuthFailure(err) {
			return netutil.ContextError(ctx, err)
		}
		return err
	}
	return nil
}

func isExplicitSNMPAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "authorization") ||
		strings.Contains(text, "community") ||
		strings.Contains(text, "unknowncommunityname") ||
		strings.Contains(text, "noaccess")
}

func classifySNMPFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if code, ok := netutil.ClassifyContextError(err); ok {
		return code
	}

	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "authorization"), strings.Contains(text, "community"), strings.Contains(text, "unknowncommunityname"), strings.Contains(text, "noaccess"):
		return result.ErrorCodeAuthentication
	case strings.Contains(text, "dial"), strings.Contains(text, "connect"), strings.Contains(text, "connection"), strings.Contains(text, "udp"), strings.Contains(text, "refused"), strings.Contains(text, "no route"), strings.Contains(text, "broken pipe"), strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}

func validateSNMPResponse(packet *gosnmp.SnmpPacket, oid string) error {
	if packet == nil {
		return errors.New("snmp returned nil packet")
	}
	if packet.Error != gosnmp.NoError {
		return fmt.Errorf("snmp returned error status %s", packet.Error)
	}
	if len(packet.Variables) == 0 {
		return errors.New("snmp returned no variables")
	}

	variable := packet.Variables[0]
	if oid != "" && variable.Name != oid {
		return fmt.Errorf("snmp returned unexpected oid %q", variable.Name)
	}
	switch variable.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView:
		return fmt.Errorf("snmp returned non-readable varbind type %s", variable.Type)
	}
	if variable.Value == nil {
		return errors.New("snmp returned empty value")
	}
	return nil
}
