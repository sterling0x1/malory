//go:build linux && amd64

package engine

import (
	"context"
	"sync"
)

// PointerJob is independent of the debugger ptrace loop. A long search never
// blocks JSON status/cancel requests or traps for a running watchpoint.
type PointerJob struct {
	mu        sync.RWMutex
	cancel    context.CancelFunc
	state     string
	progress  PointerChainProgress
	result    *PointerChainResult
	errorText string
}

type PointerJobStatus struct {
	State string `json:"state"`
	PointerChainProgress
	Result *PointerChainResult `json:"result,omitempty"`
	Error  string              `json:"error,omitempty"`
}

func StartPointerJob(pid int, request PointerChainRequest) *PointerJob {
	ctx, cancel := context.WithCancel(context.Background())
	job := &PointerJob{cancel: cancel, state: "scanning", progress: PointerChainProgress{Phase: "starting"}}
	go func() {
		result, err := SearchPointerChains(ctx, pid, request, func(progress PointerChainProgress) {
			job.mu.Lock()
			job.progress = progress
			job.mu.Unlock()
		})
		job.mu.Lock()
		defer job.mu.Unlock()
		if err != nil {
			if ctx.Err() != nil {
				job.state = "cancelled"
			} else {
				job.state = "error"
			}
			job.errorText = err.Error()
		} else if ctx.Err() != nil {
			job.state = "cancelled"
		} else {
			job.state = "done"
			job.result = &result
			job.progress = result.PointerChainProgress
		}
	}()
	return job
}

func (j *PointerJob) Status() PointerJobStatus {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return PointerJobStatus{State: j.state, PointerChainProgress: j.progress, Result: j.result, Error: j.errorText}
}

func (j *PointerJob) Cancel() {
	j.mu.Lock()
	if j.state == "scanning" {
		j.progress.Phase = "cancelling"
		j.cancel()
	}
	j.mu.Unlock()
}
