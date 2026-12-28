package fleet

// The sites a template or a preset was made for (auth.Made, REVIEW R15/R21),
// as stored: NULL = every site, '' = none, else a comma list of site ids.

import (
	"database/sql"
	"strconv"
	"strings"

	"mayak/internal/auth"
)

func madeText(m auth.Made) any {
	if m.All {
		return nil
	}
	parts := make([]string, len(m.Sites))
	for i, s := range m.Sites {
		parts[i] = strconv.FormatInt(s, 10)
	}
	return strings.Join(parts, ",")
}

// madeOf: what does not parse is "every site" — only those who see them all
// may then change it (fail closed).
func madeOf(v sql.NullString) auth.Made {
	if !v.Valid {
		return auth.Made{All: true}
	}
	m := auth.Made{Sites: []int64{}}
	for _, p := range strings.Split(v.String, ",") {
		if p == "" {
			continue
		}
		id, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return auth.Made{All: true}
		}
		m.Sites = append(m.Sites, id)
	}
	return m
}

// ownerOf: the user who makes something now (an API key owns nothing).
func ownerOf(u *auth.User) any {
	if u == nil || u.APIKeyID != 0 || u.ID == 0 {
		return nil
	}
	return u.ID
}
