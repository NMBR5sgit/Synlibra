package core

import "github.com/synlibra/synlibra/internal/storage"

func storageFilter() storage.AuditFilter { return storage.AuditFilter{Limit: 100} }
