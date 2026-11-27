package smtp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	stdsmtp "net/smtp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type fakeSMTPClient struct {
	name           string
	authExtensions map[string]string
	startTLSErr    error
	authFn         func(stdsmtp.Auth) error
	closeCalls     int
	quitCalls      int
	startTLSCalls  int
}

func (c *fakeSMTPClient) Extension(name string) (bool, string) {
	value, ok := c.authExtensions[name]
	return ok, value
}

func (c *fakeSMTPClient) StartTLS(*tls.Config) error {
	c.startTLSCalls++
	return c.startTLSErr
}

func (c *fakeSMTPClient) Auth(auth stdsmtp.Auth) error {
	if c.authFn != nil {
		return c.authFn(auth)
	}
	return nil
}

func (c *fakeSMTPClient) Close() error {
	c.closeCalls++
	return nil
}

func (c *fakeSMTPClient) Quit() error {
	c.quitCalls++
	return nil
}

func TestAuthenticatorAuthenticateOnceReturnsCredentialValid(t *testing.T) {
	auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
		return nil
	})

	out := auth.AuthenticateOnce(context.Background(), strategy.Target{
		Host:     "mail.demo",
		IP:       "127.0.0.1",
		Port:     587,
		Protocol: "smtp",
	}, strategy.Credential{Username: "mailer", Password: "secret"})

	if !out.Result.Success || out.Result.FindingType != result.FindingTypeCredentialValid {
		t.Fatalf("unexpected attempt %+v", out)
	}
}

func TestAuthenticatorAuthenticateOnceMapsFailures(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want result.ErrorCode
	}{
		{name: "authentication", err: errors.New("535 authentication failed"), want: result.ErrorCodeAuthentication},
		{name: "connection", err: errors.New("dial tcp 127.0.0.1:587: connect: connection refused"), want: result.ErrorCodeConnection},
		{name: "timeout", err: context.DeadlineExceeded, want: result.ErrorCodeTimeout},
		{name: "canceled", err: context.Canceled, want: result.ErrorCodeCanceled},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := NewAuthenticator(func(context.Context, strategy.Target, strategy.Credential) error {
				return tt.err
			})

			out := auth.AuthenticateOnce(context.Background(), strategy.Target{
				Host:     "mail.demo",
				IP:       "127.0.0.1",
				Port:     587,
				Protocol: "smtp",
			}, strategy.Credential{Username: "mailer", Password: "wrong"})

			if out.Result.ErrorCode != tt.want {
				t.Fatalf("expected %q, got %+v", tt.want, out)
			}
		})
	}
}

func TestAuthenticatorFallsBackFromPlainToLoginWithFreshClient(t *testing.T) {
	originalDial := dialSMTPClient
	t.Cleanup(func() { dialSMTPClient = originalDial })

	var attempts []string
	var dialedClients []*fakeSMTPClient
	dialSMTPClient = func(context.Context, string, smtpDialPlan) (smtpClient, error) {
		client := &fakeSMTPClient{
			name:           "client",
			authExtensions: map[string]string{"AUTH": "PLAIN LOGIN"},
		}
		client.authFn = func(auth stdsmtp.Auth) error {
			mechanism := authMechanism(t, auth)
			attempts = append(attempts, mechanism+"@"+client.name)
			if mechanism == "PLAIN" {
				return errors.New("535 auth failed")
			}
			return nil
		}
		dialedClients = append(dialedClients, client)
		client.name = "client-" + strconv.Itoa(len(dialedClients))
		return client, nil
	}

	out := NewAuthenticator(nil).AuthenticateOnce(context.Background(), strategy.Target{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 587, Protocol: "smtp",
	}, strategy.Credential{Username: "mailer", Password: "secret"})

	if !out.Result.Success {
		t.Fatalf("expected success after LOGIN fallback, got %+v", out.Result)
	}
	if len(dialedClients) != 2 {
		t.Fatalf("expected 2 fresh clients, got %d", len(dialedClients))
	}
	if !slices.Equal(attempts, []string{"PLAIN@client-1", "LOGIN@client-2"}) {
		t.Fatalf("unexpected attempts: %v", attempts)
	}
}

func TestSMTPDialPlanUsesImplicitTLSForPort465(t *testing.T) {
	plan := buildDialPlan(strategy.Target{IP: "127.0.0.1", Port: 465, Protocol: "smtp"})
	if !plan.implicitTLS || plan.allowStartTLS {
		t.Fatalf("expected implicit TLS for port 465, got %+v", plan)
	}
}

func TestLoginAuthUsesSequentialStateForEmptyChallenges(t *testing.T) {
	auth := &loginAuth{username: "mailer", password: "secret"}
	proto, initial, err := auth.Start(&stdsmtp.ServerInfo{Name: "127.0.0.1", TLS: true, Auth: []string{"LOGIN"}})
	if err != nil || proto != "LOGIN" || initial != nil {
		t.Fatalf("unexpected start: proto=%q initial=%v err=%v", proto, initial, err)
	}
	first, _ := auth.Next(nil, true)
	second, _ := auth.Next(nil, true)
	third, _ := auth.Next(nil, false)
	if string(first) != "mailer" || string(second) != "secret" || third != nil {
		t.Fatalf("unexpected responses: %q %q %v", first, second, third)
	}
}

func TestSMTPAuthenticatorConcurrencyImplicitTLSAndCancel(t *testing.T) {
	// 1. 真实本地明文 AUTH PLAIN 并发测试
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go serveFakeSMTP(ln, "mailer", "secret")

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	auth := NewAuthenticator(nil)
	target := strategy.Target{Host: host, IP: host, Port: port, Protocol: "smtp"}

	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			pass := "wrong"
			if idx == 1 {
				pass = "secret"
			}
			got := auth.AuthenticateOnce(ctx, target, strategy.Credential{Username: "mailer", Password: pass})
			if idx == 1 {
				if !got.Result.Success {
					errs <- "expected success: " + got.Result.Error
				}
				return
			}
			if got.Result.Success || got.Result.ErrorCode != result.ErrorCodeAuthentication {
				errs <- "expected authentication code, got: " + string(got.Result.ErrorCode) + " (" + got.Result.Error + ")"
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}

	// 2. Implicit TLS (smtps) 成功验证
	cert := mustSMTPTestCert(t)
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer func() { _ = tlsLn.Close() }()
	go serveFakeSMTP(tlsLn, "mailer", "secret")
	tHost, tPortStr, _ := net.SplitHostPort(tlsLn.Addr().String())
	tPort, _ := strconv.Atoi(tPortStr)
	tlsOut := auth.AuthenticateOnce(context.Background(), strategy.Target{Host: tHost, IP: tHost, Port: tPort, Protocol: "smtps"}, strategy.Credential{Username: "mailer", Password: "secret"})
	if !tlsOut.Result.Success {
		t.Fatalf("expected implicit TLS success, got %+v", tlsOut.Result)
	}

	// 3. 阻塞 banner 主动取消立即返回 canceled
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("silent listen: %v", err)
	}
	defer func() { _ = silentLn.Close() }()
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		for {
			c, aErr := silentLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				<-hold
			}(c)
		}
	}()
	sHost, sPortStr, _ := net.SplitHostPort(silentLn.Addr().String())
	sPort, _ := strconv.Atoi(sPortStr)
	cancelCtx, cancelFn := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancelFn()
	}()
	start := time.Now()
	canceledOut := auth.AuthenticateOnce(cancelCtx, strategy.Target{Host: sHost, IP: sHost, Port: sPort, Protocol: "smtp"}, strategy.Credential{Username: "u", Password: "p"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancel took too long: %v", elapsed)
	}
	if canceledOut.Result.ErrorCode != result.ErrorCodeCanceled {
		t.Fatalf("expected canceled code, got %+v", canceledOut.Result)
	}
}

func serveFakeSMTP(ln net.Listener, wantUser, wantPass string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer func() { _ = conn.Close() }()
			r := bufio.NewReader(conn)
			_, _ = fmt.Fprint(conn, "220 fake-smtp ESMTP\r\n")
			for {
				line, readErr := r.ReadString('\n')
				if readErr != nil {
					return
				}
				upper := strings.ToUpper(strings.TrimSpace(line))
				switch {
				case strings.HasPrefix(upper, "EHLO "), strings.HasPrefix(upper, "HELO "):
					_, _ = fmt.Fprint(conn, "250-fake-smtp\r\n250 AUTH PLAIN LOGIN\r\n")
				case strings.HasPrefix(upper, "AUTH PLAIN "):
					raw, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN "):]))
					if decErr == nil {
						parts := strings.Split(string(raw), "\x00")
						if len(parts) == 3 && parts[1] == wantUser && parts[2] == wantPass {
							_, _ = fmt.Fprint(conn, "235 Authentication succeeded\r\n")
							continue
						}
					}
					_, _ = fmt.Fprint(conn, "535 5.7.8 Authentication failed\r\n")
				case strings.HasPrefix(upper, "AUTH LOGIN"):
					_, _ = fmt.Fprint(conn, "334 VXNlcm5hbWU6\r\n")
					uLine, _ := r.ReadString('\n')
					_, _ = fmt.Fprint(conn, "334 UGFzc3dvcmQ6\r\n")
					pLine, _ := r.ReadString('\n')
					uBytes, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(uLine))
					pBytes, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(pLine))
					if string(uBytes) == wantUser && string(pBytes) == wantPass {
						_, _ = fmt.Fprint(conn, "235 Authentication succeeded\r\n")
					} else {
						_, _ = fmt.Fprint(conn, "535 5.7.8 Authentication failed\r\n")
					}
				case strings.HasPrefix(upper, "QUIT"):
					_, _ = fmt.Fprint(conn, "221 Bye\r\n")
					return
				default:
					_, _ = fmt.Fprint(conn, "502 unimplemented\r\n")
				}
			}
		}(c)
	}
}

func mustSMTPTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return mustKeyPairFromDER(t, der, key)
}

func mustKeyPairFromDER(t *testing.T, der []byte, key *rsa.PrivateKey) tls.Certificate {
	t.Helper()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	return cert
}

func authMechanism(t *testing.T, auth stdsmtp.Auth) string {
	t.Helper()
	proto, _, err := auth.Start(&stdsmtp.ServerInfo{Name: "127.0.0.1", TLS: true, Auth: []string{"PLAIN", "LOGIN"}})
	if err != nil {
		t.Fatalf("inspect auth mechanism: %v", err)
	}
	return proto
}
