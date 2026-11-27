package engine

import (
	"context"
	"errors"
	"sync"
	"time"

	registrybridge "github.com/yrighc/gomap/pkg/secprobe/registry"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

type RunOptions struct {
	GlobalConcurrency    int
	PerTargetConcurrency int
	DefaultTimeout       time.Duration
}

type Job struct {
	Plan                strategy.Plan
	TargetKey           string
	Credentials         []strategy.Credential
	CredentialLoader    func() ([]strategy.Credential, error)
	Authenticator       registrybridge.CredentialAuthenticator
	UnauthorizedChecker registrybridge.UnauthorizedChecker
}

type Output struct {
	Status          result.Status
	Success         bool
	Attempted       bool
	Attempts        int
	Capability      strategy.Capability
	Attempt         registrybridge.Attempt
	Error           string
	ErrorCode       result.ErrorCode
	CredentialError error
}

type candidatePhase uint8

const (
	phaseUnauthorizedReady candidatePhase = iota
	phaseUnauthorizedWait
	phaseCredentials
	phaseDraining
	phaseFinalized
)

type candidateState struct {
	index           int
	job             Job
	targetKey       string
	phase           candidatePhase
	candCtx         context.Context
	candCancel      context.CancelFunc
	creds           []strategy.Credential
	credCursor      int
	unauthSent      bool
	stopDispatching bool
	inFlight        int
	attempted       bool
	attempts        int
	lastAttemptCap  strategy.Capability

	hasMatch       bool
	matchedCap     strategy.Capability
	matchedAttempt registrybridge.Attempt
	matchedStop    bool

	aborted    bool
	abortCap   strategy.Capability
	abortCode  result.ErrorCode
	abortError string
}

type workerTask struct {
	state   *candidateState
	cap     strategy.Capability
	credIdx int
	cred    strategy.Credential
	timeout time.Duration
}

type workerResult struct {
	state          *candidateState
	cap            strategy.Capability
	credIdx        int
	calledProvider bool
	attempt        registrybridge.Attempt
}

func Run(ctx context.Context, opts RunOptions, jobs []Job) []Output {
	if len(jobs) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	outputs := make([]Output, len(jobs))
	if opts.PerTargetConcurrency < 0 {
		for i, job := range jobs {
			outputs[i] = Output{
				Status:     result.StatusInterrupted,
				Capability: defaultCapability(job.Plan),
				Error:      "invalid per_target_concurrency: must be >= 0",
				ErrorCode:  result.ErrorCodeConfiguration,
			}
		}
		return outputs
	}

	globalConc := opts.GlobalConcurrency
	if globalConc <= 0 {
		globalConc = 10
	}

	// 同目标服务键存在多个候选时，目标额度取较小值。
	targetKeys := make([]string, len(jobs))
	targetQuota := make(map[string]int, len(jobs))
	for i, job := range jobs {
		if job.Plan.Execution.ConcurrencyScope != "per_target" {
			continue
		}
		key := job.TargetKey
		if key == "" {
			key = strategy.TargetServiceKey(job.Plan.Target)
		}
		targetKeys[i] = key

		k := job.Plan.Execution.ConcurrencyValue
		if opts.PerTargetConcurrency > 0 {
			k = opts.PerTargetConcurrency
		}
		if k <= 0 {
			k = 1
		}
		if existing, ok := targetQuota[key]; !ok || k < existing {
			targetQuota[key] = k
		}
	}

	if err := ctx.Err(); err != nil {
		code := contextErrorCode(err)
		for i, job := range jobs {
			outputs[i] = Output{
				Status:     result.StatusCanceled,
				Capability: defaultCapability(job.Plan),
				Error:      err.Error(),
				ErrorCode:  code,
			}
		}
		return outputs
	}

	workerTaskCh := make(chan workerTask)
	doneCh := make(chan workerResult, globalConc)
	var workerWg sync.WaitGroup
	for i := 0; i < globalConc; i++ {
		workerWg.Add(1)
		go func() {
			defer workerWg.Done()
			for task := range workerTaskCh {
				doneCh <- executeWorkerTask(ctx, task, opts.DefaultTimeout)
			}
		}()
	}
	defer func() {
		close(workerTaskCh)
		workerWg.Wait()
	}()

	var (
		active         = make([]*candidateState, 0, minInt(globalConc, len(jobs)))
		targetInFlight = make(map[string]int, len(targetQuota))
		globalInFlight = 0
		nextJobIdx     = 0
		rrCursor       = 0
		finalizedCount = 0
		parentCanceled = false
	)

	finalizeState := func(st *candidateState, out Output) {
		if st.phase == phaseFinalized {
			return
		}
		st.phase = phaseFinalized
		st.creds = nil
		if st.candCancel != nil {
			st.candCancel()
		}
		outputs[st.index] = out
		finalizedCount++
	}

	removeActiveAt := func(pos int) {
		active = append(active[:pos], active[pos+1:]...)
		if len(active) == 0 {
			rrCursor = 0
			return
		}
		if pos < rrCursor {
			rrCursor--
		}
		if rrCursor >= len(active) {
			rrCursor = 0
		}
	}

	finalizeAndRemove := func(st *candidateState, out Output) {
		finalizeState(st, out)
		for idx, item := range active {
			if item == st {
				removeActiveAt(idx)
				break
			}
		}
	}

	enterCredentialStage := func(st *candidateState) {
		if ctx.Err() != nil {
			parentCanceled = true
			finalizeAndRemove(st, canceledOutput(st, ctx.Err()))
			return
		}
		creds, err := loadJobCredentials(st.job)
		if ctx.Err() != nil {
			parentCanceled = true
			finalizeAndRemove(st, canceledOutput(st, ctx.Err()))
			return
		}
		if err != nil {
			capKind := strategy.CapabilityCredential
			if st.lastAttemptCap != "" {
				capKind = st.lastAttemptCap
			}
			finalizeAndRemove(st, Output{
				Status:          result.StatusInterrupted,
				Attempted:       st.attempted,
				Attempts:        st.attempts,
				Capability:      capKind,
				Error:           err.Error(),
				ErrorCode:       result.ErrorCodeCredentials,
				CredentialError: err,
			})
			return
		}
		if len(creds) == 0 {
			capKind := strategy.CapabilityCredential
			if st.lastAttemptCap != "" {
				capKind = st.lastAttemptCap
			}
			finalizeAndRemove(st, Output{
				Status:     result.StatusCompleted,
				Attempted:  st.attempted,
				Attempts:   st.attempts,
				Capability: capKind,
			})
			return
		}
		st.creds = creds
		st.credCursor = 0
		st.phase = phaseCredentials
	}

	admitUpToWindow := func() {
		for len(active) < globalConc && nextJobIdx < len(jobs) {
			if ctx.Err() != nil {
				parentCanceled = true
				return
			}
			idx := nextJobIdx
			nextJobIdx++

			job := jobs[idx]
			candCtx, candCancel := context.WithCancel(ctx)
			st := &candidateState{
				index:      idx,
				job:        job,
				targetKey:  targetKeys[idx],
				candCtx:    candCtx,
				candCancel: candCancel,
			}

			if job.Plan.Execution.ConcurrencyScope != "per_target" {
				finalizeState(st, Output{
					Status:     result.StatusInterrupted,
					Capability: defaultCapability(job.Plan),
					Error:      "invalid concurrency_scope: must be per_target",
					ErrorCode:  result.ErrorCodeConfiguration,
				})
				continue
			}

			hasUnauth := hasCapability(job.Plan, strategy.CapabilityUnauthorized) && job.UnauthorizedChecker != nil
			hasCred := hasCapability(job.Plan, strategy.CapabilityCredential) && job.Authenticator != nil

			switch {
			case hasUnauth:
				st.phase = phaseUnauthorizedReady
				active = append(active, st)
			case hasCred:
				active = append(active, st)
				enterCredentialStage(st)
			default:
				finalizeState(st, Output{
					Status:     result.StatusSkipped,
					Capability: defaultCapability(job.Plan),
					Error:      "unsupported protocol",
				})
			}
		}
	}

	pickNextTask := func() (workerTask, int, bool) {
		n := len(active)
		if n == 0 {
			return workerTask{}, 0, false
		}
		for offset := 0; offset < n; offset++ {
			pos := (rrCursor + offset) % n
			st := active[pos]
			if targetInFlight[st.targetKey] >= targetQuota[st.targetKey] {
				continue
			}
			switch st.phase {
			case phaseUnauthorizedReady:
				if st.unauthSent || st.stopDispatching {
					continue
				}
				return workerTask{
					state:   st,
					cap:     strategy.CapabilityUnauthorized,
					timeout: st.job.Plan.Execution.Timeout,
				}, pos, true
			case phaseCredentials:
				if st.stopDispatching || st.credCursor >= len(st.creds) {
					continue
				}
				return workerTask{
					state:   st,
					cap:     strategy.CapabilityCredential,
					credIdx: st.credCursor,
					cred:    st.creds[st.credCursor],
					timeout: st.job.Plan.Execution.Timeout,
				}, pos, true
			}
		}
		return workerTask{}, 0, false
	}

	commitDispatch := func(task workerTask, pos int) {
		st := task.state
		globalInFlight++
		targetInFlight[st.targetKey]++
		st.inFlight++
		if task.cap == strategy.CapabilityUnauthorized {
			st.unauthSent = true
			st.phase = phaseUnauthorizedWait
		} else {
			st.credCursor++
			if st.credCursor >= len(st.creds) {
				st.stopDispatching = true
			}
		}
		if len(active) > 0 {
			rrCursor = (pos + 1) % len(active)
		}
	}

	handleResult := func(res workerResult) {
		st := res.state
		globalInFlight--
		targetInFlight[st.targetKey]--
		st.inFlight--

		if res.calledProvider {
			st.attempted = true
			st.lastAttemptCap = res.cap
			if res.cap == strategy.CapabilityCredential {
				st.attempts++
			}
		}

		if res.cap == strategy.CapabilityUnauthorized {
			if res.calledProvider && res.attempt.Result.Success {
				if !st.hasMatch {
					st.hasMatch = true
					st.matchedCap = strategy.CapabilityUnauthorized
					st.matchedAttempt = res.attempt
				}
				if !st.aborted {
					st.matchedStop = true
				}
				st.stopDispatching = true
				st.phase = phaseDraining
			} else if isUnauthorizedCheckFailure(res.attempt.Result) {
				if ctx.Err() != nil {
					parentCanceled = true
				} else if !st.aborted {
					st.aborted = true
					st.abortCap = strategy.CapabilityUnauthorized
					st.abortCode = normalizeFailureCode(res.attempt.Result.ErrorCode)
					st.abortError = res.attempt.Result.Error
				}
				st.stopDispatching = true
				st.phase = phaseDraining
			} else if parentCanceled || ctx.Err() != nil {
				parentCanceled = true
				st.stopDispatching = true
				st.phase = phaseDraining
			} else {
				// 未授权正常未命中（Success=false 且 Error/ErrorCode 均为空）
				if hasCapability(st.job.Plan, strategy.CapabilityCredential) && st.job.Authenticator != nil {
					enterCredentialStage(st)
					return
				}
				finalizeAndRemove(st, Output{
					Status:     result.StatusCompleted,
					Attempted:  st.attempted,
					Attempts:   st.attempts,
					Capability: strategy.CapabilityUnauthorized,
					Attempt:    res.attempt,
				})
				return
			}
		} else {
			// Credential attempt
			if res.calledProvider && res.attempt.Result.Success {
				if !st.hasMatch {
					st.hasMatch = true
					st.matchedCap = strategy.CapabilityCredential
					st.matchedAttempt = res.attempt
				}
				if st.job.Plan.Execution.StopOnFirstSuccess {
					if !st.aborted {
						st.matchedStop = true
					}
					st.stopDispatching = true
					st.phase = phaseDraining
					st.candCancel()
				}
			} else if res.calledProvider || res.attempt.Result.ErrorCode != "" {
				code := normalizeFailureCode(res.attempt.Result.ErrorCode)
				switch code {
				case result.ErrorCodeAuthentication:
					// 仅当前凭据被拒绝，继续派发后续凭据。
				case result.ErrorCodeCanceled:
					if ctx.Err() != nil {
						parentCanceled = true
						st.stopDispatching = true
						st.phase = phaseDraining
					} else if st.matchedStop || st.aborted {
						// 命中停止或前置中止引起的内部清理取消，不覆盖已有状态。
					} else {
						// 父 context 仍有效时 provider 返回 canceled，视为 provider 异常中止。
						st.aborted = true
						st.abortCap = strategy.CapabilityCredential
						st.abortCode = result.ErrorCodeCanceled
						st.abortError = res.attempt.Result.Error
						st.stopDispatching = true
						st.phase = phaseDraining
						st.candCancel()
					}
				default:
					if !st.matchedStop && !st.aborted {
						st.aborted = true
						st.abortCap = strategy.CapabilityCredential
						st.abortCode = code
						st.abortError = res.attempt.Result.Error
					}
					st.stopDispatching = true
					st.phase = phaseDraining
					st.candCancel()
				}
			}
		}

		if st.inFlight == 0 {
			if parentCanceled || ctx.Err() != nil {
				parentCanceled = true
				finalizeAndRemove(st, canceledOutput(st, ctx.Err()))
				return
			}
			if st.aborted {
				finalizeAndRemove(st, interruptedOutput(st))
				return
			}
			if st.matchedStop {
				finalizeAndRemove(st, matchedOutput(st))
				return
			}
			if st.phase == phaseDraining || (st.phase == phaseCredentials && st.credCursor >= len(st.creds)) {
				finalizeAndRemove(st, completedOutput(st))
			}
		}
	}

	for finalizedCount < len(jobs) {
		if ctx.Err() != nil && !parentCanceled {
			parentCanceled = true
			for _, st := range active {
				st.stopDispatching = true
			}
		}
		if !parentCanceled {
			admitUpToWindow()
			if finalizedCount >= len(jobs) {
				break
			}
		}

		var (
			sendCh   chan<- workerTask
			sendTask workerTask
			sendPos  int
		)
		if !parentCanceled && globalInFlight < globalConc {
			if t, pos, ok := pickNextTask(); ok {
				sendCh = workerTaskCh
				sendTask = t
				sendPos = pos
			}
		}

		if globalInFlight == 0 && (parentCanceled || sendCh == nil) {
			if parentCanceled || ctx.Err() != nil {
				cancelErr := ctx.Err()
				if cancelErr == nil {
					cancelErr = context.Canceled
				}
				for len(active) > 0 {
					finalizeAndRemove(active[0], canceledOutput(active[0], cancelErr))
				}
				for nextJobIdx < len(jobs) {
					idx := nextJobIdx
					nextJobIdx++
					outputs[idx] = Output{
						Status:     result.StatusCanceled,
						Capability: defaultCapability(jobs[idx].Plan),
						Error:      cancelErr.Error(),
						ErrorCode:  contextErrorCode(cancelErr),
					}
					finalizedCount++
				}
				break
			}
			// 活跃窗口中所有无需再派发的已完成候选应已被 handleResult 收尾；
			// 防御性清理以防不可调度状态导致循环滞留。
			for len(active) > 0 {
				st := active[0]
				if st.aborted {
					finalizeAndRemove(st, interruptedOutput(st))
				} else if st.matchedStop {
					finalizeAndRemove(st, matchedOutput(st))
				} else {
					finalizeAndRemove(st, completedOutput(st))
				}
			}
			break
		}

		var ctxDoneCh <-chan struct{}
		if !parentCanceled {
			ctxDoneCh = ctx.Done()
		}
		select {
		case res := <-doneCh:
			handleResult(res)
		case sendCh <- sendTask:
			commitDispatch(sendTask, sendPos)
		case <-ctxDoneCh:
			parentCanceled = true
			for _, st := range active {
				st.stopDispatching = true
			}
		}
	}

	return outputs
}

func executeWorkerTask(parentCtx context.Context, task workerTask, defaultTimeout time.Duration) workerResult {
	if parentCtx.Err() != nil || task.state.candCtx.Err() != nil {
		return workerResult{
			state:          task.state,
			cap:            task.cap,
			credIdx:        task.credIdx,
			calledProvider: false,
		}
	}

	timeout := task.timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	var (
		attemptCtx context.Context
		cancel     context.CancelFunc
	)
	if timeout > 0 {
		attemptCtx, cancel = context.WithTimeout(task.state.candCtx, timeout)
	} else {
		attemptCtx, cancel = context.WithCancel(task.state.candCtx)
	}
	defer cancel()

	if err := attemptCtx.Err(); err != nil {
		// The operation budget can expire before the provider call. It is still
		// an incomplete check, not a clean miss; keep Attempted=false.
		return workerResult{
			state:          task.state,
			cap:            task.cap,
			credIdx:        task.credIdx,
			calledProvider: false,
			attempt: registrybridge.Attempt{Result: result.Attempt{
				Error: err.Error(), ErrorCode: contextErrorCode(err),
			}},
		}
	}

	var attempt registrybridge.Attempt
	switch task.cap {
	case strategy.CapabilityUnauthorized:
		attempt = task.state.job.UnauthorizedChecker.CheckUnauthorizedOnce(attemptCtx, task.state.job.Plan.Target)
	case strategy.CapabilityCredential:
		attempt = task.state.job.Authenticator.AuthenticateOnce(attemptCtx, task.state.job.Plan.Target, task.cred)
	}

	return workerResult{
		state:          task.state,
		cap:            task.cap,
		credIdx:        task.credIdx,
		calledProvider: true,
		attempt:        attempt,
	}
}

func loadJobCredentials(job Job) ([]strategy.Credential, error) {
	if job.CredentialLoader != nil {
		return job.CredentialLoader()
	}
	return job.Credentials, nil
}

func hasCapability(plan strategy.Plan, target strategy.Capability) bool {
	for _, item := range plan.Capabilities {
		if item == target {
			return true
		}
	}
	return false
}

func defaultCapability(plan strategy.Plan) strategy.Capability {
	if len(plan.Capabilities) > 0 {
		return plan.Capabilities[0]
	}
	return strategy.CapabilityCredential
}

func isUnauthorizedCheckFailure(attempt result.Attempt) bool {
	if attempt.Success {
		return false
	}
	return attempt.ErrorCode != "" || attempt.Error != ""
}

func normalizeFailureCode(code result.ErrorCode) result.ErrorCode {
	if code == "" {
		return result.ErrorCodeInsufficientConfirmation
	}
	parsed, ok := result.ParseErrorCode(string(code))
	if !ok {
		return result.ErrorCodeInsufficientConfirmation
	}
	return parsed
}

func contextErrorCode(err error) result.ErrorCode {
	if errors.Is(err, context.DeadlineExceeded) {
		return result.ErrorCodeTimeout
	}
	return result.ErrorCodeCanceled
}

func matchedOutput(st *candidateState) Output {
	return Output{
		Status:     result.StatusMatched,
		Success:    true,
		Attempted:  st.attempted,
		Attempts:   st.attempts,
		Capability: st.matchedCap,
		Attempt:    st.matchedAttempt,
	}
}

func completedOutput(st *candidateState) Output {
	capKind := st.lastAttemptCap
	if capKind == "" {
		capKind = defaultCapability(st.job.Plan)
	}
	out := Output{
		Status:     result.StatusCompleted,
		Success:    st.hasMatch,
		Attempted:  st.attempted,
		Attempts:   st.attempts,
		Capability: capKind,
	}
	if st.hasMatch {
		out.Capability = st.matchedCap
		out.Attempt = st.matchedAttempt
	}
	return out
}

func interruptedOutput(st *candidateState) Output {
	capKind := st.abortCap
	if capKind == "" {
		capKind = defaultCapability(st.job.Plan)
	}
	out := Output{
		Status:     result.StatusInterrupted,
		Success:    st.hasMatch,
		Attempted:  st.attempted,
		Attempts:   st.attempts,
		Capability: capKind,
		Error:      st.abortError,
		ErrorCode:  st.abortCode,
	}
	if st.hasMatch {
		out.Attempt = st.matchedAttempt
	}
	return out
}

func canceledOutput(st *candidateState, cancelErr error) Output {
	if cancelErr == nil {
		cancelErr = context.Canceled
	}
	capKind := st.lastAttemptCap
	if capKind == "" {
		capKind = defaultCapability(st.job.Plan)
	}
	out := Output{
		Status:     result.StatusCanceled,
		Success:    st.hasMatch,
		Attempted:  st.attempted,
		Attempts:   st.attempts,
		Capability: capKind,
		Error:      cancelErr.Error(),
		ErrorCode:  contextErrorCode(cancelErr),
	}
	if st.hasMatch {
		out.Capability = st.matchedCap
		out.Attempt = st.matchedAttempt
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
