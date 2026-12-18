package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// Well-known core_settings keys.
const (
	SettingCoreInstanceID   = "core.instance_id"
	SettingInitializedAt    = "core.initialized_at"
	SettingOwnerPrincipalID = "core.owner_principal_id"
	SettingSystemPrincipal  = "core.system_principal_id"
	SettingMachineID        = "core.machine_id"
	SettingAuthzGeneration  = "authorization.generation"
	SettingPolicyAntiRollbk = "policy.anti_rollback_sequence"
)

// GetSetting decodes a core_settings value into v. ok=false when absent.
func (q Q) GetSetting(ctx context.Context, key string, v any) (bool, error) {
	var raw string
	err := q.q.QueryRowContext(ctx, "SELECT value_json FROM core_settings WHERE key = ?", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, classify(err, "setting cannot be read")
	}
	if err := json.Unmarshal([]byte(raw), v); err != nil {
		return false, errs.Wrap(errs.DBIntegrityFailure, "setting is not valid JSON", err)
	}
	return true, nil
}

// SetSetting upserts a non-secret setting.
func (t *Tx) SetSetting(ctx context.Context, key string, v any, by *string) error {
	b, err := json.Marshal(v)
	if err != nil {
		return errs.Wrap(errs.SystemInternal, "", err)
	}
	_, err = t.tx.ExecContext(ctx, `INSERT INTO core_settings(key, value_json, updated_at, updated_by) VALUES (?,?,?,?)
		ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		key, string(b), t.NowText(), by)
	return classify(err, "setting cannot be written")
}

// AuthorizationGeneration returns the current authorization generation.
func (q Q) AuthorizationGeneration(ctx context.Context) (int64, error) {
	var g int64
	_, err := q.GetSetting(ctx, SettingAuthzGeneration, &g)
	return g, err
}

// BumpAuthorizationGeneration increments and returns the authorization generation.
func (t *Tx) BumpAuthorizationGeneration(ctx context.Context) (int64, error) {
	g, err := t.AuthorizationGeneration(ctx)
	if err != nil {
		return 0, err
	}
	g++
	return g, t.SetSetting(ctx, SettingAuthzGeneration, g, nil)
}
