// Package connutil 提供探测连接的取消绑定，不持有全局连接状态。
package connutil

import (
	"context"
	"net"
)

// CloseOnCancel 在 ctx 取消时关闭连接，打断阻塞读写。
// 返回函数用于解除绑定，并等待已经开始的关闭回调；调用方仍负责正常路径的 Close。
func CloseOnCancel(ctx context.Context, conn net.Conn) func() {
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		close(closed)
	})
	return func() {
		if !stop() {
			<-closed
		}
	}
}
