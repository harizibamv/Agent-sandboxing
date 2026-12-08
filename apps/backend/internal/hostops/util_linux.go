package hostops

import (
	"strings"

	"github.com/google/uuid"
)

func splitFields(s string) []string { return strings.Fields(s) }

func containsID(s string, id uuid.UUID) bool { return strings.Contains(s, id.String()) }
