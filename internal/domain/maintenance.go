package domain

import (
	"time"
)

type MaintenanceWindow struct {
	WindowID  string    `json:"window_id"`
	ServerID  int64     `json:"server_id"`
	Name      string    `json:"name"`
	StartTime time.Time `json:"start_time"`
	EndTime   time.Time `json:"end_time"`
	Timezone  string    `json:"timezone"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}
