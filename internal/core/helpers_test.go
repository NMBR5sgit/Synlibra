package core

import "github.com/NMBR5sgit/Synlibra/internal/storage"

func storageFilter() storage.AuditFilter { return storage.AuditFilter{Limit: 100} }
