package actions

import (
	"context"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
)

type contractExecutor struct{}

func (contractExecutor) Execute(context.Context, domain.AuthorizedAction) (domain.ActionResult, error) {
	return domain.ActionResult{}, nil
}

func TestExecutorContractRequiresAuthorizedAction(t *testing.T) {
	var executor Executor = contractExecutor{}
	if executor == nil {
		t.Fatal("executor contract is nil")
	}
}
