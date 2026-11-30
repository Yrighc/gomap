package secprobe

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/yrighc/gomap/pkg/secprobe/credentials"
	"github.com/yrighc/gomap/pkg/secprobe/engine"
	"github.com/yrighc/gomap/pkg/secprobe/metadata"
	"github.com/yrighc/gomap/pkg/secprobe/result"
	"github.com/yrighc/gomap/pkg/secprobe/strategy"
)

var runEnrichment = func(ctx context.Context, item SecurityResult, opts CredentialProbeOptions) SecurityResult {
	return enrichResult(ctx, item, opts)
}

func applyDefaults(opts *CredentialProbeOptions) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 10
	}
	if opts.Timeout <= 0 {
		opts.Timeout = time.Second
	}
}

func Run(ctx context.Context, candidates []SecurityCandidate, opts CredentialProbeOptions) RunResult {
	return RunWithRegistry(ctx, DefaultRegistry(), candidates, opts)
}

func RunWithRegistry(ctx context.Context, registry *Registry, candidates []SecurityCandidate, opts CredentialProbeOptions) RunResult {
	return runWithRegistryInternal(ctx, registry, candidates, opts)
}

func runWithRegistryInternal(ctx context.Context, registry *Registry, candidates []SecurityCandidate, opts CredentialProbeOptions) RunResult {
	if ctx == nil {
		ctx = context.Background()
	}
	applyDefaults(&opts)

	if registry == nil {
		registry = DefaultRegistry()
	}

	out := RunResult{
		Meta: SecurityMeta{Candidates: len(candidates)},
	}
	if len(candidates) == 0 {
		return out
	}

	results := make([]SecurityResult, len(candidates))

	if opts.PerTargetConcurrency < 0 {
		for i, candidate := range candidates {
			kind := defaultProbeKindForCandidate(registry, candidate, opts)
			item := defaultResultForCandidateKind(candidate, kind)
			item.Status = StatusInterrupted
			item.ErrorCode = ErrorCodeConfiguration
			item.Error = "invalid per_target_concurrency: must be >= 0"
			results[i] = item
		}
		out.Meta.Failed = len(candidates)
		out.Results = results
		return out
	}

	if err := ctx.Err(); err != nil {
		code := ErrorCodeCanceled
		if errors.Is(err, context.DeadlineExceeded) {
			code = ErrorCodeTimeout
		}
		for i, candidate := range candidates {
			kind := defaultProbeKindForCandidate(registry, candidate, opts)
			item := defaultResultForCandidateKind(candidate, kind)
			item.Status = StatusCanceled
			item.ErrorCode = code
			item.Error = err.Error()
			results[i] = item
		}
		out.Meta.Failed = len(candidates)
		out.Results = results
		return out
	}

	diagnostics := newAuthenticationDiagnostics(opts.DiagnosticWriter)
	jobs := make([]engine.Job, 0, len(candidates))
	jobIndices := make([]int, 0, len(candidates))

	for i, candidate := range candidates {
		hasCredential := registry.hasCapability(candidate, ProbeKindCredential)
		hasUnauthorized := registry.hasCapability(candidate, ProbeKindUnauthorized)

		if !hasCredential && hasUnauthorized && !opts.EnableUnauthorized {
			item := defaultResultForCandidateKind(candidate, ProbeKindUnauthorized)
			item.Status = StatusSkipped
			item.Error = "unauthorized probe disabled"
			results[i] = item
			out.Meta.Skipped++
			continue
		}

		plan, ok := compilePlanForCandidate(candidate, opts, hasCredential, hasUnauthorized)
		if !ok || len(plan.Capabilities) == 0 {
			item := defaultResultForCandidate(registry, candidate, opts)
			item.Status = StatusSkipped
			item.Error = "unsupported protocol"
			results[i] = item
			out.Meta.Skipped++
			continue
		}

		auth, _ := registry.lookupAtomicCredential(candidate)
		checker, _ := registry.lookupAtomicUnauthorized(candidate)

		job := engine.Job{
			Plan:                plan,
			TargetKey:           strategy.TargetServiceKey(plan.Target),
			Authenticator:       auth,
			UnauthorizedChecker: checker,
		}
		if hasCredential && auth != nil {
			var diagnosticAuth *diagnosticAuthenticator
			if diagnostics != nil {
				diagnosticAuth = diagnostics.wrap(len(jobs), plan.Target, auth)
				job.Authenticator = diagnosticAuth
			}
			svc := candidate.Service
			job.CredentialLoader = func() ([]strategy.Credential, error) {
				creds, err := credentialsForCandidate(svc, opts)
				if diagnosticAuth != nil {
					diagnosticAuth.credentialsLoaded(len(creds), err == nil)
				}
				if err != nil {
					return nil, err
				}
				return strategyCredentials(creds), nil
			}
		}

		jobs = append(jobs, job)
		jobIndices = append(jobIndices, i)
	}

	if len(jobs) > 0 {
		engineOuts := engine.Run(ctx, engine.RunOptions{
			GlobalConcurrency:    opts.Concurrency,
			PerTargetConcurrency: opts.PerTargetConcurrency,
			DefaultTimeout:       opts.Timeout,
		}, jobs)
		diagnostics.report(engineOuts)

		for j, engOut := range engineOuts {
			idx := jobIndices[j]
			candidate := candidates[idx]
			res := engineOutputToSecurityResult(candidate, engOut)
			results[idx] = res

			if engOut.Attempted {
				out.Meta.Attempted++
			}
			switch {
			case res.Status == StatusSkipped:
				out.Meta.Skipped++
			case res.Success:
				out.Meta.Succeeded++
			default:
				out.Meta.Failed++
			}
		}
	}

	if opts.EnableEnrichment && ctx.Err() == nil {
		results = applyEnrichment(ctx, results, opts)
	}
	out.Results = results
	return out
}

func engineOutputToSecurityResult(candidate SecurityCandidate, engOut engine.Output) SecurityResult {
	kind := probeKindForCapability(engOut.Capability)
	findingType := defaultFindingTypeForKind(kind)
	if engOut.Attempt.Result.FindingType != "" {
		findingType = engOut.Attempt.Result.FindingType
	}

	res := SecurityResult{
		Target:      candidate.Target,
		ResolvedIP:  candidate.ResolvedIP,
		Port:        candidate.Port,
		Service:     candidate.Service,
		ProbeKind:   kind,
		FindingType: findingType,
		Status:      engOut.Status,
		Success:     engOut.Success,
		Error:       engOut.Error,
		ErrorCode:   engOut.ErrorCode,
	}
	if engOut.Success {
		res.Username = engOut.Attempt.Result.Username
		res.Password = engOut.Attempt.Result.Password
		res.Evidence = engOut.Attempt.Result.Evidence
	}
	return res
}

func credentialsForCandidate(protocol string, opts CredentialProbeOptions) ([]Credential, error) {
	if len(opts.Credentials) > 0 {
		return dedupeCredentials(opts.Credentials), nil
	}

	rawToken := rawProtocolToken(protocol)
	normalizedToken := normalizeProtocolToken(protocol)
	spec, ok, err := lookupRuntimeMetadataSpec(rawToken, normalizedToken, 0)
	if err != nil {
		return nil, fmt.Errorf("load secprobe metadata: %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("credential dictionary not found for protocol %s", protocol)
	}

	profile := credentials.ProfileFromMetadata(spec.Name, spec.Dictionary)
	profile = profile.WithScanProfile(string(credentials.ScanProfileDefault))

	generated, _, err := (credentials.Generator{}).Generate(credentials.GenerateInput{
		Profile: profile,
	})
	if err != nil {
		return nil, translateCredentialGenerationError(protocol, err)
	}
	return coreCredentials(generated), nil
}

func translateCredentialGenerationError(protocol string, err error) error {
	if !credentials.IsMissingSource(err) {
		return err
	}
	return fmt.Errorf("credential dictionary not found for protocol %s", protocol)
}

func defaultResultForCandidate(registry *Registry, candidate SecurityCandidate, opts CredentialProbeOptions) SecurityResult {
	kind := defaultProbeKindForCandidate(registry, candidate, opts)
	return defaultResultForCandidateKind(candidate, kind)
}

func defaultResultForCandidateKind(candidate SecurityCandidate, kind ProbeKind) SecurityResult {
	return SecurityResult{
		Target:      candidate.Target,
		ResolvedIP:  candidate.ResolvedIP,
		Port:        candidate.Port,
		Service:     candidate.Service,
		ProbeKind:   kind,
		FindingType: defaultFindingTypeForKind(kind),
	}
}

func applyEnrichment(ctx context.Context, results []SecurityResult, opts CredentialProbeOptions) []SecurityResult {
	if !opts.EnableEnrichment || len(results) == 0 || ctx.Err() != nil {
		return results
	}

	out := make([]SecurityResult, len(results))
	copy(out, results)
	for i, item := range out {
		if ctx.Err() != nil {
			break
		}
		if !item.Success {
			continue
		}
		enriched := runEnrichment(ctx, item, opts)
		// 补采仅补充 Enrichment 数据，不得覆盖执行 Status、ErrorCode 或 Success。
		item.Enrichment = enriched.Enrichment
		out[i] = item
	}
	return out
}

func defaultProbeKindForCandidate(registry *Registry, candidate SecurityCandidate, opts CredentialProbeOptions) ProbeKind {
	for _, kind := range probeKindsForCandidate(opts) {
		if registry != nil && registry.hasCapability(candidate, kind) {
			return kind
		}
	}
	return ProbeKindCredential
}

func defaultFindingTypeForKind(kind ProbeKind) result.FindingType {
	if kind == ProbeKindUnauthorized {
		return FindingTypeUnauthorizedAccess
	}
	return FindingTypeCredentialValid
}

func probeKindForCapability(capability strategy.Capability) ProbeKind {
	if capability == strategy.CapabilityUnauthorized {
		return ProbeKindUnauthorized
	}
	return ProbeKindCredential
}

func strategyCredentials(creds []Credential) []strategy.Credential {
	if len(creds) == 0 {
		return nil
	}
	out := make([]strategy.Credential, 0, len(creds))
	for _, cred := range creds {
		out = append(out, strategy.Credential{
			Username: cred.Username,
			Password: cred.Password,
		})
	}
	return out
}

func coreCredentials(creds []strategy.Credential) []Credential {
	if len(creds) == 0 {
		return nil
	}
	out := make([]Credential, 0, len(creds))
	for _, cred := range creds {
		out = append(out, Credential{
			Username: cred.Username,
			Password: cred.Password,
		})
	}
	return out
}

func compilePlanForCandidate(candidate SecurityCandidate, opts CredentialProbeOptions, hasCredential, hasUnauthorized bool) (strategy.Plan, bool) {
	spec, ok := runtimeMetadataSpecForCandidate(candidate)
	if !ok {
		if !hasCredential && !hasUnauthorized {
			return strategy.Plan{}, false
		}
		// 外部注册自定义协议：未知锁定风险保守取 1。
		spec = metadata.Spec{
			Name:  canonicalProtocolToken(candidate.Service),
			Ports: []int{candidate.Port},
			Capabilities: metadata.Capabilities{
				Credential:   hasCredential,
				Unauthorized: hasUnauthorized,
			},
			Results: metadata.ResultProfile{
				CredentialSuccessType:   string(result.FindingTypeCredentialValid),
				UnauthorizedSuccessType: string(result.FindingTypeUnauthorizedAccess),
			},
		}
	} else {
		spec.Capabilities.Credential = spec.Capabilities.Credential && hasCredential
		spec.Capabilities.Unauthorized = spec.Capabilities.Unauthorized && hasUnauthorized
	}

	return strategy.Compile(spec, strategy.CompileInput{
		Target:               candidate.Target,
		IP:                   candidate.ResolvedIP,
		Port:                 candidate.Port,
		EnableUnauthorized:   opts.EnableUnauthorized,
		EnableEnrichment:     opts.EnableEnrichment,
		StopOnSuccess:        opts.StopOnSuccess,
		PerTargetConcurrency: opts.PerTargetConcurrency,
		Timeout:              opts.Timeout,
		Credentials:          strategyCredentials(opts.Credentials),
	}), true
}

func runtimeMetadataSpecForCandidate(candidate SecurityCandidate) (metadata.Spec, bool) {
	rawToken := rawProtocolToken(candidate.Service)
	normalizedToken := normalizeProtocolToken(candidate.Service)
	spec, ok, err := lookupRuntimeMetadataSpec(rawToken, normalizedToken, candidate.Port)
	if err != nil {
		panic(fmt.Errorf("load secprobe metadata: %w", err))
	}
	return spec, ok
}

func lookupRuntimeMetadataSpec(rawToken, token string, port int) (metadata.Spec, bool, error) {
	specs, err := builtinMetadataSpecsOnceValue()
	if err != nil {
		return metadata.Spec{}, false, err
	}

	if rawToken != "" {
		for _, spec := range specs {
			if spec.Name == rawToken || containsString(spec.Aliases, rawToken) {
				if !tokenSupportsPort(rawToken, port) {
					return metadata.Spec{}, false, nil
				}
				if port != 0 && requiresStrictPortMatch(spec.Name) && !containsPort(spec.Ports, port) {
					return metadata.Spec{}, false, nil
				}
				return spec, true, nil
			}
		}
	}

	if token != "" {
		for _, spec := range specs {
			if spec.Name == token || containsString(spec.Aliases, token) {
				if rawToken != "" && !tokenSupportsPort(rawToken, port) {
					return metadata.Spec{}, false, nil
				}
				if port != 0 && requiresStrictPortMatch(spec.Name) && !containsPort(spec.Ports, port) {
					return metadata.Spec{}, false, nil
				}
				return spec, true, nil
			}
		}
	}

	if port != 0 {
		for _, spec := range specs {
			if containsPort(spec.Ports, port) {
				return spec, true, nil
			}
		}
	}

	return metadata.Spec{}, false, nil
}

func probeKindsForCandidate(opts CredentialProbeOptions) []ProbeKind {
	if opts.EnableUnauthorized {
		return []ProbeKind{ProbeKindUnauthorized, ProbeKindCredential}
	}
	return []ProbeKind{ProbeKindCredential}
}
