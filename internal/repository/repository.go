// Package repository isolates storage from orchestration and check logic.
package repository

import (
	"context"

	"veraxcore/internal/model"
)

type Repository interface {
	Save(context.Context, model.Report) error
}
