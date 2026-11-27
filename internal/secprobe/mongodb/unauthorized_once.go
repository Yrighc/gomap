package mongodb

import (
	"context"

	"github.com/yrighc/gomap/internal/secprobe/netutil"
	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
	"go.mongodb.org/mongo-driver/bson"
)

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
		code := classifyMongoFailure(err)
		if code == result.ErrorCodeAuthentication {
			// 目标要求认证，属于正常未命中，Error/ErrorCode 留空以便进入凭据阶段。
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
		Evidence:    "listDatabaseNames succeeded without authentication",
		FindingType: result.FindingTypeUnauthorizedAccess,
	}}
}

func checkUnauthorizedOnce(ctx context.Context, target strategy.Target) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	timeout := netutil.TimeoutFromContext(ctx)
	client, err := openMongoUnauthorizedClient(ctx, target, timeout)
	if err != nil {
		if isExplicitMongoAuthFailure(err) && ctx.Err() == nil {
			return err
		}
		return netutil.ContextError(ctx, err)
	}
	defer disconnectMongoClient(client, timeout)

	names, err := client.ListDatabaseNames(ctx, bson.D{})
	if err != nil {
		if isExplicitMongoAuthFailure(err) && ctx.Err() == nil {
			return err
		}
		return netutil.ContextError(ctx, err)
	}
	if len(names) == 0 {
		return errMongoNoVisibleDatabases
	}
	return nil
}
