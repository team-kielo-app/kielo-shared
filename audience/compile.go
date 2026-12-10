package audience

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Query is SQL plus the arguments for its placeholders.
type Query struct {
	SQL  string
	Args []any
}

const (
	realLearner     = "EXISTS (SELECT 1 FROM users.learner_class_v1 lc WHERE lc.user_id = u.id AND lc.class = 'real')"
	payersCTEPrefix = "WITH payers AS MATERIALIZED (SELECT DISTINCT user_id FROM users.growth_charges_v1 WHERE user_id IS NOT NULL) "
)

type builder struct {
	first          int
	args           []any
	usePayersCTE   bool
	needsPayersCTE bool
}

func (b *builder) arg(v any) string {
	b.args = append(b.args, v)
	return "$" + strconv.Itoa(b.first+len(b.args)-1)
}

func (d Definition) where(firstArg int, usePayersCTE bool) (sql string, args []any, needsPayersCTE bool, err error) {
	if firstArg < 1 {
		return "", nil, false, errors.New("placeholders are numbered from 1")
	}
	if verr := d.Validate(); verr != nil {
		return "", nil, false, verr
	}
	b := &builder{first: firstArg, usePayersCTE: usePayersCTE}
	parts := make([]string, 0, len(d.All)+1)
	// Every audience is real learners, except one that asks for the team
	// (sandbox/staff accounts are classed staff) or carries an explicit account
	// condition (which already constrains users.learner_class_v1 to a subset of
	// 'real'/'guest', so prepending a base EXISTS would evaluate the view twice).
	if !d.targetsTeam() && !d.hasAccount() {
		parts = append(parts, realLearner)
	}
	for _, c := range d.All {
		cond, cerr := c.compile()
		if cerr != nil {
			return "", nil, false, cerr
		}
		parts = append(parts, cond(b))
	}
	return strings.Join(parts, " AND "), b.args, b.needsPayersCTE, nil
}

// Members selects the ids of the learners in the audience. Placeholders are numbered from firstArg.
func (d Definition) Members(firstArg int) (Query, error) {
	where, args, needsPayers, err := d.where(firstArg, true)
	if err != nil {
		return Query{}, err
	}
	prefix := ""
	if needsPayers {
		prefix = payersCTEPrefix
	}
	return Query{SQL: prefix + "SELECT u.id FROM users.users u WHERE " + where, Args: args}, nil
}

// Count counts the learners in the audience.
func (d Definition) Count(firstArg int) (Query, error) {
	where, args, needsPayers, err := d.where(firstArg, true)
	if err != nil {
		return Query{}, err
	}
	prefix := ""
	if needsPayers {
		prefix = payersCTEPrefix
	}
	return Query{SQL: prefix + "SELECT count(*) FROM users.users u WHERE " + where, Args: args}, nil
}

// Member asks whether one learner is in the audience. The learner id is the caller's placeholder $userArg
// (a uuid); Args holds only the audience's own arguments, numbered from firstArg.
func (d Definition) Member(userArg, firstArg int) (Query, error) {
	where, args, _, err := d.where(firstArg, false)
	if err != nil {
		return Query{}, err
	}
	if userArg < 1 || (userArg >= firstArg && userArg < firstArg+len(args)) {
		return Query{}, fmt.Errorf("placeholder $%d for the learner clashes with the audience's own placeholders", userArg)
	}
	sql := "SELECT EXISTS (SELECT 1 FROM users.users u WHERE u.id = $" + strconv.Itoa(userArg) + "::uuid AND " + where + ")"
	return Query{SQL: sql, Args: args}, nil
}

func (d Definition) targetsTeam() bool {
	for _, c := range d.All {
		if c.Field == "kielo_team" {
			return true
		}
	}
	return false
}

func (d Definition) hasAccount() bool {
	for _, c := range d.All {
		if c.Field == "account" {
			return true
		}
	}
	return false
}
