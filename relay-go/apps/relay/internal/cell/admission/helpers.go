package admission

import (
	"math"
	"strconv"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

const maxSafeInteger = int64(1<<53 - 1)

func sqlText(row database.SqlRow, field string) string {
	value, present := row[field]
	if !present {
		panic("invalid_" + field)
	}
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		panic("invalid_" + field)
	}
}

func optionalSQLText(row database.SqlRow, field string) *string {
	value, present := row[field]
	if !present || value == nil {
		return nil
	}
	text := sqlText(row, field)
	return &text
}

func sqlInt(row database.SqlRow, field string) int64 {
	value, present := row[field]
	if !present {
		panic("invalid_" + field)
	}
	result, ok := integerValue(value)
	if !ok {
		panic("invalid_" + field)
	}
	return result
}

func integerValue(value any) (int64, bool) {
	switch typed := value.(type) {
	case int64:
		return typed, typed >= -maxSafeInteger && typed <= maxSafeInteger
	case int:
		return int64(typed), int64(typed) >= -maxSafeInteger && int64(typed) <= maxSafeInteger
	case int32:
		return int64(typed), true
	case uint32:
		return int64(typed), true
	case uint64:
		if typed > uint64(maxSafeInteger) {
			return 0, false
		}
		return int64(typed), true
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) ||
			typed < -float64(maxSafeInteger) || typed > float64(maxSafeInteger) {
			return 0, false
		}
		return int64(typed), true
	case float32:
		return integerValue(float64(typed))
	case string:
		parsed, err := strconv.ParseInt(typed, 10, 64)
		if err != nil {
			return 0, false
		}
		return parsed, parsed >= -maxSafeInteger && parsed <= maxSafeInteger
	case []byte:
		return integerValue(string(typed))
	default:
		return 0, false
	}
}
