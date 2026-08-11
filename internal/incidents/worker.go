package incidents

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type WorkerStore interface {
	ListServers(ctx context.Context) ([]domain.Server, error)
	ListIncidents(ctx context.Context, serverID int64, limit int) ([]domain.Incident, error)
}

type IncidentWorker struct {
	store          WorkerStore
	incidentEngine *IncidentEngine
	interval       time.Duration
	logger         *slog.Logger
	stopCh         chan struct{}
	wg             sync.WaitGroup
}

func NewIncidentWorker(store WorkerStore, engine *IncidentEngine, interval time.Duration, logger *slog.Logger) *IncidentWorker {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &IncidentWorker{
		store:          store,
		incidentEngine: engine,
		interval:       interval,
		logger:         logger,
		stopCh:         make(chan struct{}),
	}
}

func (w *IncidentWorker) Start(ctx context.Context) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		ticker := time.NewTicker(w.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-w.stopCh:
				return
			case <-ticker.C:
				w.evaluateAll(ctx)
			}
		}
	}()
}

func (w *IncidentWorker) Stop() {
	close(w.stopCh)
	w.wg.Wait()
}

func (w *IncidentWorker) evaluateAll(ctx context.Context) {
	servers, err := w.store.ListServers(ctx)
	if err != nil {
		w.logger.Error("incident worker failed to list servers", "error", err)
		return
	}

	for _, s := range servers {
		if !s.Enabled {
			continue
		}
		// Periodically inspect server active incidents for verification / timeout reconciliation
		incidents, err := w.store.ListIncidents(ctx, s.ID, 10)
		if err != nil {
			continue
		}
		for _, inc := range incidents {
			if inc.State == domain.IncidentOpen || inc.State == domain.IncidentRemediating {
				w.logger.Debug("evaluating incident in background worker", "incident_id", inc.IncidentID, "server_id", s.ID)
			}
		}
	}
}
