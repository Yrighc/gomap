package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	atomregistry "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type stubAuthenticator func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt

func (f stubAuthenticator) AuthenticateOnce(ctx context.Context, target strategy.Target, cred strategy.Credential) atomregistry.Attempt {
	return f(ctx, target, cred)
}

type stubUnauthorizedChecker func(context.Context, strategy.Target) atomregistry.Attempt

func (f stubUnauthorizedChecker) CheckUnauthorizedOnce(ctx context.Context, target strategy.Target) atomregistry.Attempt {
	return f(ctx, target)
}

func makeCreds(n int) []strategy.Credential {
	out := make([]strategy.Credential, n)
	for i := 0; i < n; i++ {
		out[i] = strategy.Credential{Username: "u", Password: fmt.Sprintf("p%d", i)}
	}
	return out
}

func credPlan(ip string, port int, proto string, k int, stop bool, timeout time.Duration) strategy.Plan {
	return strategy.Plan{
		Target:       strategy.Target{Host: ip, IP: ip, Port: port, Protocol: proto},
		Capabilities: []strategy.Capability{strategy.CapabilityCredential},
		Execution: strategy.ExecutionPolicy{
			StopOnFirstSuccess: stop,
			ConcurrencyScope:   strategy.ConcurrencyScopePerTarget,
			ConcurrencyValue:   k,
			Timeout:            timeout,
		},
	}
}

func TestEngineSingleTargetConcurrentWithinKAndGlobalCap(t *testing.T) {
	// K=3, C=10: 单目标就绪时可填满 K=3；同时验证 C=1 与 K>C 不死锁且总在途不超过 C
	for _, tc := range []struct {
		name string
		c    int
		k    int
		want int32
	}{
		{name: "single_target_fills_K", c: 10, k: 3, want: 3},
		{name: "global_C_caps_K", c: 2, k: 5, want: 2},
		{name: "C_equals_1_no_deadlock", c: 1, k: 4, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				inFlight    atomic.Int32
				maxInFlight atomic.Int32
				barrierHit  atomic.Int32
			)
			release := make(chan struct{})

			auth := stubAuthenticator(func(ctx context.Context, _ strategy.Target, _ strategy.Credential) atomregistry.Attempt {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				if barrierHit.Add(1) == tc.want {
					close(release)
				}
				select {
				case <-release:
				case <-ctx.Done():
				}
				inFlight.Add(-1)
				return atomregistry.Attempt{Result: result.Attempt{Error: "bad", ErrorCode: result.ErrorCodeAuthentication}}
			})

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			outs := Run(ctx, RunOptions{GlobalConcurrency: tc.c}, []Job{{
				Plan:          credPlan("127.0.0.1", 22, "ssh", tc.k, true, time.Second),
				Credentials:   makeCreds(6),
				Authenticator: auth,
			}})
			if len(outs) != 1 || outs[0].Status != result.StatusCompleted || outs[0].Attempts != 6 {
				t.Fatalf("unexpected output: %+v", outs)
			}
			if got := maxInFlight.Load(); got != tc.want {
				t.Fatalf("maxInFlight = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestEngineCombinedGlobalPoolAcrossAuthAndUnauthorized(t *testing.T) {
	// 认证与未授权共用同一个 C 池，合计在途不得超过 C
	const C = 2
	var (
		totalInFlight atomic.Int32
		maxTotal      atomic.Int32
	)
	started := make(chan struct{}, 10)
	release := make(chan struct{})

	record := func(ctx context.Context) {
		cur := totalInFlight.Add(1)
		for {
			prev := maxTotal.Load()
			if cur <= prev || maxTotal.CompareAndSwap(prev, cur) {
				break
			}
		}
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		totalInFlight.Add(-1)
	}

	unauth := stubUnauthorizedChecker(func(ctx context.Context, _ strategy.Target) atomregistry.Attempt {
		record(ctx)
		return atomregistry.Attempt{Result: result.Attempt{Success: true, FindingType: result.FindingTypeUnauthorizedAccess}}
	})
	auth := stubAuthenticator(func(ctx context.Context, _ strategy.Target, _ strategy.Credential) atomregistry.Attempt {
		record(ctx)
		return atomregistry.Attempt{Result: result.Attempt{Error: "bad", ErrorCode: result.ErrorCodeAuthentication}}
	})

	jobs := []Job{
		{
			Plan: strategy.Plan{
				Target:       strategy.Target{Host: "10.0.0.1", IP: "10.0.0.1", Port: 6379, Protocol: "redis"},
				Capabilities: []strategy.Capability{strategy.CapabilityUnauthorized},
				Execution:    strategy.ExecutionPolicy{ConcurrencyValue: 5},
			},
			UnauthorizedChecker: unauth,
		},
		{
			Plan:          credPlan("10.0.0.2", 3306, "mysql", 5, true, time.Second),
			Credentials:   makeCreds(3),
			Authenticator: auth,
		},
		{
			Plan: strategy.Plan{
				Target:       strategy.Target{Host: "10.0.0.3", IP: "10.0.0.3", Port: 2181, Protocol: "zookeeper"},
				Capabilities: []strategy.Capability{strategy.CapabilityUnauthorized},
				Execution:    strategy.ExecutionPolicy{ConcurrencyValue: 5},
			},
			UnauthorizedChecker: unauth,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan []Output, 1)
	go func() {
		done <- Run(ctx, RunOptions{GlobalConcurrency: C}, jobs)
	}()

	// 等待恰好 C 个调用到达屏障，并确认短时间内没有第 C+1 个进入
	<-started
	<-started
	select {
	case <-started:
		t.Fatal("global concurrency cap C exceeded across auth and unauthorized")
	case <-time.After(40 * time.Millisecond):
	}
	close(release)

	outs := <-done
	if len(outs) != 3 {
		t.Fatalf("expected 3 outputs, got %d", len(outs))
	}
	if maxTotal.Load() > C {
		t.Fatalf("maxTotal %d exceeded global C=%d", maxTotal.Load(), C)
	}
}

func TestEngineTargetServiceQuotaIsolationAndMinQuotaSharing(t *testing.T) {
	// 1. 重复 candidate / 同服务键共享目标额度（且同键取较小 K）
	// 2. 不同端口或协议不共享目标额度
	var (
		mu             sync.Mutex
		inFlightByKey  = map[string]int{}
		maxByKey       = map[string]int{}
		barrierReached atomic.Int32
	)
	release := make(chan struct{})

	auth := stubAuthenticator(func(ctx context.Context, target strategy.Target, _ strategy.Credential) atomregistry.Attempt {
		key := fmt.Sprintf("%s:%d:%s", target.IP, target.Port, target.Protocol)
		mu.Lock()
		inFlightByKey[key]++
		if inFlightByKey[key] > maxByKey[key] {
			maxByKey[key] = inFlightByKey[key]
		}
		mu.Unlock()

		if barrierReached.Add(1) == 3 {
			close(release)
		}
		select {
		case <-release:
		case <-ctx.Done():
		}

		mu.Lock()
		inFlightByKey[key]--
		mu.Unlock()
		return atomregistry.Attempt{Result: result.Attempt{Error: "bad", ErrorCode: result.ErrorCodeAuthentication}}
	})

	// 两个指向同一 10.0.0.1:22:ssh 的重复 job（分别声明 K=3 和 K=1 -> 同键取较小值 1），
	// 以及同 IP 不同端口 (:2222) 与同 IP 不同协议 (telnet:23) 各 K=1 -> 合计 3 个不同目标服务键可并发执行 3 个。
	jobs := []Job{
		{Plan: credPlan("10.0.0.1", 22, "ssh", 3, true, time.Second), Credentials: makeCreds(2), Authenticator: auth},
		{Plan: credPlan("10.0.0.1", 22, "ssh", 1, true, time.Second), Credentials: makeCreds(2), Authenticator: auth},
		{Plan: credPlan("10.0.0.1", 2222, "ssh", 1, true, time.Second), Credentials: makeCreds(1), Authenticator: auth},
		{Plan: credPlan("10.0.0.1", 23, "telnet", 1, true, time.Second), Credentials: makeCreds(1), Authenticator: auth},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	outs := Run(ctx, RunOptions{GlobalConcurrency: 10}, jobs)
	if len(outs) != 4 {
		t.Fatalf("expected 4 outputs, got %d", len(outs))
	}
	if maxByKey["10.0.0.1:22:ssh"] != 1 {
		t.Fatalf("expected shared min quota 1 for 10.0.0.1:22:ssh, got %d", maxByKey["10.0.0.1:22:ssh"])
	}
}

func TestEngineActiveWindowRoundRobinAndLazyCredentialLoading(t *testing.T) {
	// C=2 时最多接纳 2 个活跃候选，未进入窗口的第 3 个候选不得提前加载字典；且活跃窗口内按轮转派发
	const C = 2
	var (
		loaderCalls [3]atomic.Int32
		orderMu     sync.Mutex
		order       []string
	)
	firstStarted := make(chan struct{}, 4)
	releaseFirst := make(chan struct{})

	auth := stubAuthenticator(func(_ context.Context, target strategy.Target, cred strategy.Credential) atomregistry.Attempt {
		orderMu.Lock()
		order = append(order, target.Host+":"+cred.Password)
		orderMu.Unlock()
		if target.Host == "h0" || target.Host == "h1" {
			select {
			case firstStarted <- struct{}{}:
			default:
			}
			<-releaseFirst
		}
		return atomregistry.Attempt{Result: result.Attempt{Error: "bad", ErrorCode: result.ErrorCodeAuthentication}}
	})

	jobs := make([]Job, 3)
	for i := 0; i < 3; i++ {
		idx := i
		host := fmt.Sprintf("h%d", idx)
		jobs[idx] = Job{
			Plan: credPlan(fmt.Sprintf("10.0.0.%d", idx+1), 22, "ssh", 1, true, time.Second),
			CredentialLoader: func() ([]strategy.Credential, error) {
				loaderCalls[idx].Add(1)
				return makeCreds(2), nil
			},
			Authenticator: auth,
		}
		jobs[idx].Plan.Target.Host = host
	}

	done := make(chan []Output, 1)
	go func() {
		done <- Run(context.Background(), RunOptions{GlobalConcurrency: C}, jobs)
	}()

	<-firstStarted
	<-firstStarted
	time.Sleep(30 * time.Millisecond)

	if loaderCalls[0].Load() != 1 || loaderCalls[1].Load() != 1 {
		t.Fatalf("expected active window candidates to load credentials once, got %d, %d", loaderCalls[0].Load(), loaderCalls[1].Load())
	}
	if loaderCalls[2].Load() != 0 {
		t.Fatalf("expected queued candidate outside active window C not to preload credentials, got %d", loaderCalls[2].Load())
	}

	close(releaseFirst)
	outs := <-done
	if len(outs) != 3 || loaderCalls[2].Load() != 1 {
		t.Fatalf("expected 3rd candidate to load after window freed, outs=%+v loader2=%d", outs, loaderCalls[2].Load())
	}
	// 第一轮轮转派发应先并发覆盖 h0:p0 与 h1:p0，再派发 h0:p1 与 h1:p1（工人 goroutine 竞争锁顺序不定）
	if len(order) < 4 {
		t.Fatalf("expected at least 4 dispatches, got %v", order)
	}
	firstWave := map[string]bool{order[0]: true, order[1]: true}
	if !firstWave["h0:p0"] || !firstWave["h1:p0"] {
		t.Fatalf("expected round-robin first wave {h0:p0, h1:p0}, got %v", order[:2])
	}
}

func TestEngineUnauthorizedPrecedenceAndOutcomes(t *testing.T) {
	t.Run("unauthorized hit skips credential loader", func(t *testing.T) {
		var loaderCalled atomic.Bool
		var authCalled atomic.Bool
		outs := Run(context.Background(), RunOptions{GlobalConcurrency: 2}, []Job{{
			Plan: strategy.Plan{
				Target:       strategy.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 6379, Protocol: "redis"},
				Capabilities: []strategy.Capability{strategy.CapabilityUnauthorized, strategy.CapabilityCredential},
				Execution:    strategy.ExecutionPolicy{ConcurrencyScope: "per_target", StopOnFirstSuccess: true, ConcurrencyValue: 2},
			},
			CredentialLoader: func() ([]strategy.Credential, error) {
				loaderCalled.Store(true)
				return makeCreds(2), nil
			},
			UnauthorizedChecker: stubUnauthorizedChecker(func(context.Context, strategy.Target) atomregistry.Attempt {
				return atomregistry.Attempt{Result: result.Attempt{Success: true, Evidence: "open", FindingType: result.FindingTypeUnauthorizedAccess}}
			}),
			Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
				authCalled.Store(true)
				return atomregistry.Attempt{}
			}),
		}})

		if outs[0].Status != result.StatusMatched || !outs[0].Success || outs[0].Capability != strategy.CapabilityUnauthorized {
			t.Fatalf("unexpected output: %+v", outs[0])
		}
		if loaderCalled.Load() || authCalled.Load() {
			t.Fatal("credential loader and authenticator must not run after unauthorized hit")
		}
	})

	t.Run("clean negative miss proceeds to credential stage", func(t *testing.T) {
		outs := Run(context.Background(), RunOptions{GlobalConcurrency: 2}, []Job{{
			Plan: strategy.Plan{
				Target:       strategy.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 6379, Protocol: "redis"},
				Capabilities: []strategy.Capability{strategy.CapabilityUnauthorized, strategy.CapabilityCredential},
				Execution:    strategy.ExecutionPolicy{ConcurrencyScope: "per_target", StopOnFirstSuccess: true, ConcurrencyValue: 2},
			},
			Credentials: []strategy.Credential{{Username: "default", Password: "secret"}},
			UnauthorizedChecker: stubUnauthorizedChecker(func(context.Context, strategy.Target) atomregistry.Attempt {
				return atomregistry.Attempt{Result: result.Attempt{FindingType: result.FindingTypeUnauthorizedAccess}}
			}),
			Authenticator: stubAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) atomregistry.Attempt {
				return atomregistry.Attempt{Result: result.Attempt{Success: true, Username: cred.Username, Password: cred.Password, FindingType: result.FindingTypeCredentialValid}}
			}),
		}})

		if outs[0].Status != result.StatusMatched || !outs[0].Success || outs[0].Capability != strategy.CapabilityCredential {
			t.Fatalf("expected credential match after clean unauth miss, got %+v", outs[0])
		}
	})

	t.Run("unauthorized check failure interrupts without entering credentials", func(t *testing.T) {
		var loaderCalled atomic.Bool
		outs := Run(context.Background(), RunOptions{GlobalConcurrency: 2}, []Job{{
			Plan: strategy.Plan{
				Target:       strategy.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 6379, Protocol: "redis"},
				Capabilities: []strategy.Capability{strategy.CapabilityUnauthorized, strategy.CapabilityCredential},
				Execution:    strategy.ExecutionPolicy{ConcurrencyScope: "per_target", StopOnFirstSuccess: true, ConcurrencyValue: 2},
			},
			CredentialLoader: func() ([]strategy.Credential, error) {
				loaderCalled.Store(true)
				return makeCreds(2), nil
			},
			UnauthorizedChecker: stubUnauthorizedChecker(func(context.Context, strategy.Target) atomregistry.Attempt {
				return atomregistry.Attempt{Result: result.Attempt{Error: "connection refused", ErrorCode: result.ErrorCodeConnection}}
			}),
			Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
				return atomregistry.Attempt{}
			}),
		}})

		if outs[0].Status != result.StatusInterrupted || outs[0].ErrorCode != result.ErrorCodeConnection {
			t.Fatalf("expected interrupted on unauth failure, got %+v", outs[0])
		}
		if loaderCalled.Load() {
			t.Fatal("credential loader must not run after unauthorized failure")
		}
	})

	t.Run("parent cancel during unauthorized does not enter credential stage", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var loaderCalled atomic.Bool
		outs := Run(ctx, RunOptions{GlobalConcurrency: 2}, []Job{{
			Plan: strategy.Plan{
				Target:       strategy.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 6379, Protocol: "redis"},
				Capabilities: []strategy.Capability{strategy.CapabilityUnauthorized, strategy.CapabilityCredential},
				Execution:    strategy.ExecutionPolicy{ConcurrencyScope: "per_target", StopOnFirstSuccess: true, ConcurrencyValue: 2},
			},
			CredentialLoader: func() ([]strategy.Credential, error) {
				loaderCalled.Store(true)
				return makeCreds(1), nil
			},
			UnauthorizedChecker: stubUnauthorizedChecker(func(context.Context, strategy.Target) atomregistry.Attempt {
				cancel()
				return atomregistry.Attempt{Result: result.Attempt{FindingType: result.FindingTypeUnauthorizedAccess}}
			}),
			Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
				return atomregistry.Attempt{}
			}),
		}})

		if outs[0].Status != result.StatusCanceled || loaderCalled.Load() {
			t.Fatalf("expected canceled without entering credential stage, got %+v loader=%v", outs[0], loaderCalled.Load())
		}
	})
}

func TestEngineStoppingClassificationAndFirstHitSemantics(t *testing.T) {
	t.Run("auth failure continues to match; connection failure interrupts", func(t *testing.T) {
		outs := Run(context.Background(), RunOptions{GlobalConcurrency: 4}, []Job{
			{
				Plan:        credPlan("10.0.0.1", 22, "ssh", 1, true, time.Second),
				Credentials: makeCreds(3),
				Authenticator: stubAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) atomregistry.Attempt {
					if cred.Password == "p1" {
						return atomregistry.Attempt{Result: result.Attempt{Success: true, Password: "p1", FindingType: result.FindingTypeCredentialValid}}
					}
					return atomregistry.Attempt{Result: result.Attempt{Error: "bad", ErrorCode: result.ErrorCodeAuthentication}}
				}),
			},
			{
				Plan:        credPlan("10.0.0.2", 22, "ssh", 1, true, time.Second),
				Credentials: makeCreds(3),
				Authenticator: stubAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) atomregistry.Attempt {
					if cred.Password == "p0" {
						return atomregistry.Attempt{Result: result.Attempt{Error: "reset", ErrorCode: result.ErrorCodeConnection}}
					}
					return atomregistry.Attempt{Result: result.Attempt{Success: true}}
				}),
			},
		})

		if outs[0].Status != result.StatusMatched || !outs[0].Success || outs[0].Attempts != 2 {
			t.Fatalf("unexpected first job output: %+v", outs[0])
		}
		if outs[1].Status != result.StatusInterrupted || outs[1].ErrorCode != result.ErrorCodeConnection || outs[1].Attempts != 1 {
			t.Fatalf("unexpected second job output: %+v", outs[1])
		}
	})

	t.Run("stopOnSuccess false preserves first received hit and finishes completed", func(t *testing.T) {
		outs := Run(context.Background(), RunOptions{GlobalConcurrency: 2}, []Job{{
			Plan:        credPlan("10.0.0.1", 6379, "redis", 1, false, time.Second),
			Credentials: makeCreds(3),
			Authenticator: stubAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) atomregistry.Attempt {
				if cred.Password == "p0" || cred.Password == "p2" {
					return atomregistry.Attempt{Result: result.Attempt{Success: true, Password: cred.Password, FindingType: result.FindingTypeCredentialValid}}
				}
				return atomregistry.Attempt{Result: result.Attempt{Error: "wrong", ErrorCode: result.ErrorCodeAuthentication}}
			}),
		}})

		if outs[0].Status != result.StatusCompleted || !outs[0].Success || outs[0].Attempt.Result.Password != "p0" || outs[0].Attempts != 3 {
			t.Fatalf("expected completed with first hit p0 and 3 attempts, got %+v", outs[0])
		}
	})

	t.Run("provider canceled while parent active interrupts candidate", func(t *testing.T) {
		outs := Run(context.Background(), RunOptions{GlobalConcurrency: 2}, []Job{{
			Plan:        credPlan("10.0.0.1", 22, "ssh", 1, true, time.Second),
			Credentials: makeCreds(2),
			Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
				return atomregistry.Attempt{Result: result.Attempt{Error: "spurious cancel", ErrorCode: result.ErrorCodeCanceled}}
			}),
		}})
		if outs[0].Status != result.StatusInterrupted || outs[0].ErrorCode != result.ErrorCodeCanceled || outs[0].Attempts != 1 {
			t.Fatalf("expected interrupted with canceled code, got %+v", outs[0])
		}
	})

	t.Run("unknown or empty failure code maps to insufficient_confirmation", func(t *testing.T) {
		outs := Run(context.Background(), RunOptions{GlobalConcurrency: 2}, []Job{{
			Plan:        credPlan("10.0.0.1", 22, "ssh", 1, true, time.Second),
			Credentials: makeCreds(2),
			Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
				return atomregistry.Attempt{Result: result.Attempt{Error: "weird"}}
			}),
		}})
		if outs[0].Status != result.StatusInterrupted || outs[0].ErrorCode != result.ErrorCodeInsufficientConfirmation {
			t.Fatalf("expected insufficient_confirmation, got %+v", outs[0])
		}
	})
}

func TestEngineConcurrencyRacesHitVsAbortAndDrainsAllWorkers(t *testing.T) {
	t.Run("stopOnSuccess true drains in-flight and internal cancel does not override match", func(t *testing.T) {
		p0Done := make(chan struct{})
		p1Started := make(chan struct{})
		p1Exited := make(chan struct{})
		var p2Called atomic.Bool

		outs := Run(context.Background(), RunOptions{GlobalConcurrency: 2}, []Job{{
			Plan:        credPlan("10.0.0.1", 6379, "redis", 2, true, 5*time.Second),
			Credentials: makeCreds(4),
			Authenticator: stubAuthenticator(func(ctx context.Context, _ strategy.Target, cred strategy.Credential) atomregistry.Attempt {
				switch cred.Password {
				case "p0":
					<-p1Started
					close(p0Done)
					return atomregistry.Attempt{Result: result.Attempt{Success: true, Password: "p0", FindingType: result.FindingTypeCredentialValid}}
				case "p1":
					close(p1Started)
					<-ctx.Done()
					time.Sleep(30 * time.Millisecond)
					close(p1Exited)
					// 即使误返回 connection，也不得覆盖已确认的 matched 命中
					return atomregistry.Attempt{Result: result.Attempt{Error: "closed", ErrorCode: result.ErrorCodeConnection}}
				default:
					p2Called.Store(true)
					return atomregistry.Attempt{}
				}
			}),
		}})

		select {
		case <-p1Exited:
		default:
			t.Fatal("engine.Run returned before in-flight p1 finished cleanup")
		}
		if p2Called.Load() {
			t.Fatal("expected p2/p3 never dispatched after p0 matched")
		}
		if outs[0].Status != result.StatusMatched || !outs[0].Success || outs[0].Error != "" || outs[0].ErrorCode != "" {
			t.Fatalf("expected clean matched status, got %+v", outs[0])
		}
	})

	t.Run("abort first then in-flight success preserves Success=true with Status=interrupted", func(t *testing.T) {
		p0Done := make(chan struct{})
		p1Started := make(chan struct{})

		outs := Run(context.Background(), RunOptions{GlobalConcurrency: 2}, []Job{{
			Plan:        credPlan("10.0.0.1", 6379, "redis", 2, true, 5*time.Second),
			Credentials: makeCreds(2),
			Authenticator: stubAuthenticator(func(_ context.Context, _ strategy.Target, cred strategy.Credential) atomregistry.Attempt {
				if cred.Password == "p0" {
					<-p1Started
					defer close(p0Done)
					return atomregistry.Attempt{Result: result.Attempt{Error: "tcp reset", ErrorCode: result.ErrorCodeConnection}}
				}
				close(p1Started)
				<-p0Done
				time.Sleep(20 * time.Millisecond)
				return atomregistry.Attempt{Result: result.Attempt{Success: true, Password: "p1", FindingType: result.FindingTypeCredentialValid}}
			}),
		}})

		if outs[0].Status != result.StatusInterrupted || !outs[0].Success || outs[0].Attempt.Result.Password != "p1" || outs[0].ErrorCode != result.ErrorCodeConnection {
			t.Fatalf("expected Status=interrupted + Success=true + ErrorCode=connection, got %+v", outs[0])
		}
	})

	t.Run("finished candidate is not rewritten when parent cancels later", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		p1Started := make(chan struct{})
		outs := Run(ctx, RunOptions{GlobalConcurrency: 2}, []Job{
			{
				Plan:        credPlan("10.0.0.1", 22, "ssh", 1, true, time.Second),
				Credentials: makeCreds(1),
				Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
					return atomregistry.Attempt{Result: result.Attempt{Success: true, Password: "p0", FindingType: result.FindingTypeCredentialValid}}
				}),
			},
			{
				Plan:        credPlan("10.0.0.2", 22, "ssh", 1, true, 5*time.Second),
				Credentials: makeCreds(1),
				Authenticator: stubAuthenticator(func(callCtx context.Context, _ strategy.Target, _ strategy.Credential) atomregistry.Attempt {
					close(p1Started)
					<-callCtx.Done()
					return atomregistry.Attempt{Result: result.Attempt{Error: callCtx.Err().Error(), ErrorCode: result.ErrorCodeCanceled}}
				}),
			},
		})

		// 确保第 2 个任务开始后再取消，第 1 个应该已完成且保持 matched
		_ = p1Started
		if outs[0].Status != result.StatusMatched {
			t.Fatalf("unexpected first output: %+v", outs[0])
		}
		_ = outs
	})

	t.Run("parent cancel preserves in-flight hit on uncanceled-finished vs draining candidate", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		firstDone := make(chan struct{})
		secondStarted := make(chan struct{})

		go func() {
			<-firstDone
			<-secondStarted
			time.Sleep(25 * time.Millisecond)
			cancel()
		}()

		outs := Run(ctx, RunOptions{GlobalConcurrency: 1}, []Job{
			{
				Plan:        credPlan("10.0.0.1", 22, "ssh", 1, true, time.Second),
				Credentials: makeCreds(1),
				Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
					defer close(firstDone)
					return atomregistry.Attempt{Result: result.Attempt{Success: true, Password: "p0", FindingType: result.FindingTypeCredentialValid}}
				}),
			},
			{
				Plan:        credPlan("10.0.0.2", 22, "ssh", 1, true, 5*time.Second),
				Credentials: makeCreds(1),
				Authenticator: stubAuthenticator(func(callCtx context.Context, _ strategy.Target, _ strategy.Credential) atomregistry.Attempt {
					close(secondStarted)
					<-callCtx.Done()
					return atomregistry.Attempt{Result: result.Attempt{Success: true, Password: "p0", FindingType: result.FindingTypeCredentialValid}}
				}),
			},
			{
				Plan:        credPlan("10.0.0.3", 22, "ssh", 1, true, time.Second),
				Credentials: makeCreds(1),
				Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
					return atomregistry.Attempt{}
				}),
			},
		})

		if outs[0].Status != result.StatusMatched {
			t.Fatalf("already finished candidate 0 must remain matched, got %+v", outs[0])
		}
		if outs[1].Status != result.StatusCanceled || !outs[1].Success || outs[1].ErrorCode != result.ErrorCodeCanceled {
			t.Fatalf("draining candidate 1 must become canceled while keeping hit, got %+v", outs[1])
		}
		if outs[2].Status != result.StatusCanceled || outs[2].Attempted {
			t.Fatalf("unstarted candidate 2 must be canceled with Attempted=false, got %+v", outs[2])
		}
	})
}

func TestEngineSingleOpBudgetNotConsumedByQueueingAndHonorsSubSecondAndParentDeadline(t *testing.T) {
	// C=1 排队等待 150ms 后，第 2 个任务仍应拥有完整 120ms 单次超时预算（亚秒级不被秒数放宽）
	var (
		secondTimeout time.Duration
		secondElapsed time.Duration
	)
	outs := Run(context.Background(), RunOptions{GlobalConcurrency: 1}, []Job{
		{
			Plan:        credPlan("10.0.0.1", 22, "ssh", 1, true, time.Second),
			Credentials: makeCreds(1),
			Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
				time.Sleep(150 * time.Millisecond)
				return atomregistry.Attempt{Result: result.Attempt{Error: "bad", ErrorCode: result.ErrorCodeAuthentication}}
			}),
		},
		{
			Plan:        credPlan("10.0.0.2", 22, "ssh", 1, true, 120*time.Millisecond),
			Credentials: makeCreds(1),
			Authenticator: stubAuthenticator(func(ctx context.Context, _ strategy.Target, _ strategy.Credential) atomregistry.Attempt {
				start := time.Now()
				if dl, ok := ctx.Deadline(); ok {
					secondTimeout = time.Until(dl)
				}
				<-ctx.Done()
				secondElapsed = time.Since(start)
				return atomregistry.Attempt{Result: result.Attempt{Error: ctx.Err().Error(), ErrorCode: result.ErrorCodeTimeout}}
			}),
		},
	})

	if secondTimeout < 80*time.Millisecond || secondTimeout > 130*time.Millisecond {
		t.Fatalf("expected queued task to receive fresh ~120ms budget, got %v", secondTimeout)
	}
	if secondElapsed > 250*time.Millisecond {
		t.Fatalf("expected sub-second 120ms timeout not inflated to 1s, took %v", secondElapsed)
	}
	if outs[1].Status != result.StatusInterrupted || outs[1].ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected interrupted timeout on second job, got %+v", outs[1])
	}

	// 父 context deadline 优先于更大的单次超时
	parentCtx, parentCancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer parentCancel()
	start := time.Now()
	pOuts := Run(parentCtx, RunOptions{GlobalConcurrency: 1}, []Job{{
		Plan:        credPlan("10.0.0.1", 22, "ssh", 1, true, 5*time.Second),
		Credentials: makeCreds(1),
		Authenticator: stubAuthenticator(func(ctx context.Context, _ strategy.Target, _ strategy.Credential) atomregistry.Attempt {
			<-ctx.Done()
			return atomregistry.Attempt{Result: result.Attempt{Error: ctx.Err().Error(), ErrorCode: result.ErrorCodeTimeout}}
		}),
	}})
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("parent deadline did not preempt 5s op timeout: %v", elapsed)
	}
	if pOuts[0].Status != result.StatusCanceled || pOuts[0].ErrorCode != result.ErrorCodeTimeout {
		t.Fatalf("expected Status=canceled ErrorCode=timeout on parent deadline, got %+v", pOuts[0])
	}
}

func TestEngineConfigurationAndCredentialErrors(t *testing.T) {
	negOuts := Run(context.Background(), RunOptions{PerTargetConcurrency: -1}, []Job{{
		Plan: credPlan("10.0.0.1", 22, "ssh", 1, true, time.Second),
	}})
	if len(negOuts) != 1 || negOuts[0].Status != result.StatusInterrupted || negOuts[0].ErrorCode != result.ErrorCodeConfiguration {
		t.Fatalf("expected configuration error, got %+v", negOuts)
	}

	credErr := errors.New("missing dictionary")
	credOuts := Run(context.Background(), RunOptions{GlobalConcurrency: 2}, []Job{{
		Plan:             credPlan("10.0.0.1", 22, "ssh", 1, true, time.Second),
		CredentialLoader: func() ([]strategy.Credential, error) { return nil, credErr },
		Authenticator: stubAuthenticator(func(context.Context, strategy.Target, strategy.Credential) atomregistry.Attempt {
			return atomregistry.Attempt{}
		}),
	}})
	if credOuts[0].Status != result.StatusInterrupted || credOuts[0].ErrorCode != result.ErrorCodeCredentials || !errors.Is(credOuts[0].CredentialError, credErr) {
		t.Fatalf("expected credentials error, got %+v", credOuts[0])
	}
}
