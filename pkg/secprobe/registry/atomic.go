package registry

import (
	"context"

	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

// Attempt 封装单次原子探测操作的结果。
type Attempt struct {
	Result result.Attempt
}

// CredentialAuthenticator 定义单次凭据认证契约：
// 同一实例必须可被并发调用，每次调用隔离连接与状态，并响应 ctx deadline/cancel 与完成资源回收。
type CredentialAuthenticator interface {
	AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) Attempt
}

// UnauthorizedChecker 定义单次未授权检查契约：
// 必须区分三种结果：
// - 命中：Success=true
// - 正常未命中：Success=false 且 Error/ErrorCode 为空
// - 检查失败：Success=false 且 ErrorCode 为标准错误码
type UnauthorizedChecker interface {
	CheckUnauthorizedOnce(ctx context.Context, target strategy.Target) Attempt
}
