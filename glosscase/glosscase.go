// Package glosscase writes an English gloss the way a dictionary does: a
// common-noun, adjective or verb gloss starts in lower case ("dog", "to run"),
// and only a name keeps its capital ("Monday", "Ministry of Defense").
//
// 740 of 13,739 active Finnish base words had a capitalised meaning
// (prod 2026-12-11), 389 of them for a lower-case Finnish lemma that is not a
// name: Dolphin, Map, Twice, Activity, Ingredient. The ingest and lookup
// writers produced them; this is the one rule they now share.
package glosscase

import (
	_ "embed"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

//go:embed common_words.txt
var commonWordsFile string

// alwaysCapital are words a gloss capitalises wherever they stand: days,
// months, nationalities, languages, places and brands. A word is in this
// list even when it is also an everyday word (march, may, polish, china).
var alwaysCapital = map[string]struct{}{
	"africa": {}, "african": {}, "america": {}, "american": {}, "april": {}, "arab": {}, "arabic": {},
	"argentine": {}, "asia": {}, "asian": {}, "athens": {}, "august": {}, "austrian": {}, "baltic": {},
	"belarus": {}, "belgian": {}, "berlin": {}, "brazilian": {}, "brit": {}, "british": {}, "brussels": {},
	"buddhist": {}, "bulgarian": {}, "canadian": {}, "catholic": {}, "chilean": {}, "china": {}, "chinese": {},
	"christian": {}, "christians": {}, "christmas": {}, "colorado": {}, "copenhagen": {}, "croatian": {},
	"danish": {}, "december": {}, "democrat": {}, "denmark": {}, "dutch": {}, "easter": {}, "english": {},
	"espoo": {}, "estonia": {}, "estonian": {}, "europe": {}, "european": {}, "facebook": {}, "february": {},
	"finland": {}, "finnish": {}, "france": {}, "french": {}, "friday": {}, "geneva": {}, "german": {},
	"germany": {}, "god": {}, "google": {}, "greek": {}, "helsinki": {}, "hindu": {}, "hungarian": {}, "indian": {},
	"instagram": {}, "internet": {}, "iranian": {}, "iraqi": {}, "irish": {}, "israeli": {}, "italian": {},
	"january": {}, "japan": {}, "japanese": {}, "jewish": {}, "july": {}, "june": {}, "korean": {}, "lapland": {},
	"latin": {}, "latvian": {}, "lithuanian": {}, "london": {}, "lutheran": {}, "madrid": {}, "march": {},
	"markdown": {}, "may": {}, "mexican": {}, "midsummer": {}, "monday": {}, "moscow": {}, "muslim": {}, "nato": {},
	"new": {}, "nordic": {}, "norway": {}, "norwegian": {}, "november": {}, "october": {}, "orthodox": {},
	"oslo": {}, "oulu": {}, "pakistani": {}, "paris": {}, "patriot": {}, "peruvian": {}, "polish": {},
	"portuguese": {}, "republican": {}, "riga": {}, "romanian": {}, "rome": {}, "russia": {}, "russian": {},
	"sami": {}, "saturday": {}, "scandinavian": {}, "scottish": {}, "september": {}, "serbian": {}, "soviet": {},
	"spanish": {}, "stockholm": {}, "sunday": {}, "sweden": {}, "swedish": {}, "swiss": {}, "tallinn": {},
	"tampere": {}, "thai": {}, "thursday": {}, "tuesday": {}, "turkish": {}, "turku": {}, "twitter": {},
	"ukraine": {}, "ukrainian": {}, "unesco": {}, "vantaa": {}, "vienna": {}, "vietnamese": {}, "warsaw": {},
	"washington": {}, "wednesday": {}, "welsh": {}, "youtube": {},
}

var (
	commonOnce sync.Once
	commonSet  map[string]struct{}
	wordRE     = regexp.MustCompile(`^[A-Za-z']+`)
	boundaryRE = regexp.MustCompile(`([,;/(] ?| - )`)
	capTokenRE = regexp.MustCompile(`[A-Z][a-z]`)
)

func common() map[string]struct{} {
	commonOnce.Do(func() {
		commonSet = map[string]struct{}{}
		for _, w := range strings.Fields(commonWordsFile) {
			commonSet[w] = struct{}{}
		}
	})
	return commonSet
}

// Normalizer lowers the first letter of a gloss's senses. Extra is a second
// word list (a migration run can add a full dictionary); nil for write time.
type Normalizer struct {
	Extra map[string]struct{}
}

func (n Normalizer) known(word string) bool {
	if _, ok := common()[word]; ok {
		return true
	}
	_, ok := n.Extra[word]
	return ok
}

func posHead(pos string) string {
	pos = strings.ToLower(strings.TrimSpace(pos))
	if i := strings.IndexAny(pos, " /(,"); i >= 0 {
		return pos[:i]
	}
	return pos
}

// Normalize is the gloss for a word: unchanged unless the word is a lower-case
// lemma that is not a proper noun and the gloss opens with a common English
// word. Every later sense of such a gloss is lowered too, except a name.
func Normalize(term, pos, meaning string) string {
	return Normalizer{}.Normalize(term, pos, meaning)
}

func (n Normalizer) Normalize(term, pos, meaning string) string {
	term = strings.TrimSpace(term)
	if meaning == "" || term == "" {
		return meaning
	}
	first, _ := utf8.DecodeRuneInString(term)
	if !unicode.IsLetter(first) || !unicode.IsLower(first) || strings.HasPrefix(posHead(pos), "proper") {
		return meaning
	}
	if m := meaning[0]; m < 'A' || m > 'Z' {
		return meaning
	}
	idx := boundaryRE.FindAllStringIndex(meaning, -1)
	var b strings.Builder
	start := 0
	for i := 0; i <= len(idx); i++ {
		end := len(meaning)
		if i < len(idx) {
			end = idx[i][0]
		}
		sense := meaning[start:end]
		if i == 0 {
			lowered := n.lowerSense(sense, true)
			if lowered == sense {
				return meaning
			}
			sense = lowered
		} else {
			sense = n.lowerSense(sense, false)
		}
		b.WriteString(sense)
		if i < len(idx) {
			b.WriteString(meaning[idx[i][0]:idx[i][1]])
			start = idx[i][1]
		}
	}
	return b.String()
}

func (n Normalizer) lowerSense(sense string, lead bool) string {
	word := wordRE.FindString(sense)
	if word == "" || len(sense) < 2 || sense[0] < 'A' || sense[0] > 'Z' || len(word) < 2 || word[1] < 'a' || word[1] > 'z' {
		return sense
	}
	low := strings.ToLower(word)
	if _, capital := alwaysCapital[low]; capital {
		return sense
	}
	if lead && !n.known(low) {
		return sense
	}
	if capTokenRE.MatchString(sense[len(word):]) {
		return sense
	}
	return low + sense[len(word):]
}
