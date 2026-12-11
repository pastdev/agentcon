package jsfilter

import (
	"fmt"

	"github.com/dop251/goja"

	"github.com/pastdev/agentcon/internal/bouncer/chain"
)

// approvalInterrupt is the value the VM is interrupted with when an
// opted-in prompt fails fast, which run tells apart from the watchdog's.
var approvalInterrupt = &struct{ name string }{"approval required"}

// unwatchedOpt reads the unwatched option of ask() or requestClaim(). An
// invalid value throws a TypeError.
func (i *instance) unwatchedOpt(v goja.Value, fn string) string {
	opts, ok := v.(*goja.Object)
	if !ok {
		return chain.UnwatchedWait
	}
	u := opts.Get("unwatched")
	if u == nil || goja.IsUndefined(u) || goja.IsNull(u) {
		return chain.UnwatchedWait
	}
	s, ok := u.Export().(string)
	if !ok || !chain.ValidUnwatched(s) {
		panic(i.vm.NewTypeError(fmt.Sprintf("%s: unwatched must be %q or %q", fn, chain.UnwatchedWait, chain.UnwatchedRetry)))
	}
	if s == "" {
		return chain.UnwatchedWait
	}
	return s
}

// requireApproval ends the request with resp, the approval-required
// denial. It interrupts the VM, which JS cannot catch, so no filter code
// after the call can turn the denial into another answer. The returned
// promise never settles.
func (i *instance) requireApproval(resp *chain.Response) goja.Value {
	i.approval = resp
	i.vm.Interrupt(approvalInterrupt)
	p, _, _ := i.vm.NewPromise()
	return i.vm.ToValue(p)
}
