package mongodb

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/x/mongo/driver"
)

var errMongoNoVisibleDatabases = errors.New("listDatabaseNames returned no visible databases")

type mongoClient interface {
	ListDatabaseNames(context.Context, any) ([]string, error)
	Disconnect(context.Context) error
}

type mongoClientAdapter struct {
	client *mongo.Client
}

func (a mongoClientAdapter) ListDatabaseNames(ctx context.Context, filter any) ([]string, error) {
	return a.client.ListDatabaseNames(ctx, filter)
}

func (a mongoClientAdapter) Disconnect(ctx context.Context) error {
	return a.client.Disconnect(ctx)
}

type mongoContextDialer struct {
	ctx context.Context
}

func (d mongoContextDialer) DialContext(dctx context.Context, _ string, address string) (net.Conn, error) {
	if dctx == nil {
		dctx = d.ctx
	}
	raw, err := (&net.Dialer{}).DialContext(dctx, "tcp", address)
	if err != nil {
		return nil, netutil.ContextError(d.ctx, err)
	}
	return netutil.BindConn(d.ctx, raw), nil
}

var openMongoCredentialClient = func(ctx context.Context, target strategy.Target, timeout time.Duration, cred strategy.Credential) (mongoClient, error) {
	return openMongoClientURI(ctx, mongoCredentialURI(target, cred), timeout)
}

var openMongoUnauthorizedClient = func(ctx context.Context, target strategy.Target, timeout time.Duration) (mongoClient, error) {
	return openMongoClientURI(ctx, mongoURI(netutil.TargetHost(target), target.Port), timeout)
}

func openMongoClientURI(ctx context.Context, uri string, timeout time.Duration) (mongoClient, error) {
	clientOptions := options.Client().
		ApplyURI(uri).
		SetDialer(mongoContextDialer{ctx: ctx})
	if timeout > 0 {
		clientOptions.
			SetServerSelectionTimeout(timeout).
			SetConnectTimeout(timeout).
			SetSocketTimeout(timeout)
	}
	client, err := mongo.Connect(ctx, clientOptions)
	if err != nil {
		return nil, err
	}
	return mongoClientAdapter{client: client}, nil
}

type Authenticator struct {
	auth func(context.Context, strategy.Target, strategy.Credential) (registrybridge.Attempt, error)
}

func NewAuthenticator(auth func(context.Context, strategy.Target, strategy.Credential) (registrybridge.Attempt, error)) Authenticator {
	if auth == nil {
		auth = authenticateOnce
	}
	return Authenticator{auth: auth}
}

func (a Authenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) registrybridge.Attempt {
	attempt, err := a.auth(ctx, target, cred)
	if err != nil {
		return registrybridge.Attempt{Result: result.Attempt{
			Error:       err.Error(),
			ErrorCode:   classifyMongoFailure(err),
			FindingType: result.FindingTypeCredentialValid,
		}}
	}
	if attempt.Result.FindingType == "" {
		attempt.Result.FindingType = result.FindingTypeCredentialValid
	}
	if attempt.Result.Success && attempt.Result.Username == "" {
		attempt.Result.Username = cred.Username
	}
	if attempt.Result.Success && attempt.Result.Password == "" {
		attempt.Result.Password = cred.Password
	}
	return attempt
}

func authenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) (registrybridge.Attempt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return registrybridge.Attempt{}, err
	}

	timeout := netutil.TimeoutFromContext(ctx)
	client, err := openMongoCredentialClient(ctx, target, timeout, cred)
	if err != nil {
		if isExplicitMongoAuthFailure(err) && ctx.Err() == nil {
			return registrybridge.Attempt{}, err
		}
		return registrybridge.Attempt{}, netutil.ContextError(ctx, err)
	}
	defer disconnectMongoClient(client, timeout)

	names, err := client.ListDatabaseNames(ctx, bson.D{})
	if err != nil {
		if isExplicitMongoAuthFailure(err) && ctx.Err() == nil {
			return registrybridge.Attempt{}, err
		}
		return registrybridge.Attempt{}, netutil.ContextError(ctx, err)
	}
	if len(names) == 0 {
		return registrybridge.Attempt{}, errMongoNoVisibleDatabases
	}

	return registrybridge.Attempt{
		Result: result.Attempt{
			Success:     true,
			Username:    cred.Username,
			Password:    cred.Password,
			Evidence:    "listDatabaseNames succeeded after authentication",
			FindingType: result.FindingTypeCredentialValid,
		},
	}, nil
}

func disconnectMongoClient(client mongoClient, timeout time.Duration) {
	if client == nil {
		return
	}
	cleanupTimeout := 2 * time.Second
	if timeout > cleanupTimeout {
		cleanupTimeout = timeout
	}
	disconnectCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	_ = client.Disconnect(disconnectCtx)
}

func mongoURI(host string, port int) string {
	return fmtURI(host, port, nil)
}

func mongoCredentialURI(target strategy.Target, cred strategy.Credential) string {
	return fmtURI(netutil.TargetHost(target), target.Port, url.UserPassword(cred.Username, cred.Password))
}

func fmtURI(host string, port int, user *url.Userinfo) string {
	return (&url.URL{
		Scheme:   "mongodb",
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		Path:     "/",
		RawQuery: "directConnection=true",
		User:     user,
	}).String()
}

func isExplicitMongoAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	// SASL is a handshake stage, not proof that a credential was rejected.
	// Its wrappers may contain transport failures or context cancellation.
	if _, ok := netutil.ClassifyContextError(err); ok {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return false
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return false
	}
	var commandError mongo.CommandError
	if errors.As(err, &commandError) {
		return commandError.Code == 13 || commandError.Code == 18
	}
	var driverError driver.Error
	if errors.As(err, &driverError) {
		return driverError.Code == 13 || driverError.Code == 18
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "authentication failed") ||
		strings.Contains(text, "requires authentication") ||
		strings.Contains(text, "not authorized") ||
		strings.Contains(text, "unauthorized")
}

func classifyMongoFailure(err error) result.ErrorCode {
	if err == nil {
		return ""
	}
	if code, ok := netutil.ClassifyContextError(err); ok {
		return code
	}
	if errors.Is(err, errMongoNoVisibleDatabases) {
		return result.ErrorCodeInsufficientConfirmation
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return result.ErrorCodeConnection
	}

	var networkError net.Error
	if errors.As(err, &networkError) {
		return result.ErrorCodeConnection
	}
	if isExplicitMongoAuthFailure(err) {
		return result.ErrorCodeAuthentication
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "server selection"),
		strings.Contains(text, "dial"),
		strings.Contains(text, "connect"),
		strings.Contains(text, "connection"),
		strings.Contains(text, "refused"),
		strings.Contains(text, "reset by peer"),
		strings.Contains(text, "no route"),
		strings.Contains(text, "broken pipe"),
		strings.Contains(text, "eof"):
		return result.ErrorCodeConnection
	default:
		return result.ErrorCodeInsufficientConfirmation
	}
}
