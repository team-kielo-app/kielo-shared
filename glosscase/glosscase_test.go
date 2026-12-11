package glosscase

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNormalizeLowersACommonGloss(t *testing.T) {
	for _, tc := range []struct{ term, pos, in, want string }{
		{"koira", "Noun", "Dog", "dog"},
		{"kartta", "Noun", "Map", "map"},
		{"aktiviteetti", "Noun", "Activity", "activity"},
		{"etelä", "Noun", "South", "south"},
		{"pyytää", "Verb", "To ask, to request", "to ask, to request"},
		{"ajelehtia", "Verb", "To drift, To float aimlessly", "to drift, to float aimlessly"},
		{"rauhoitettu", "Adjective", "Protected / conserved", "protected / conserved"},
		{"laskija", "Noun", "Skier / Rider (one who descends)", "skier / rider (one who descends)"},
		{"tutkimusmatka", "Noun", "Expedition, Research trip", "expedition, research trip"},
		{"huomen", "Noun", "Morning (used as 'Good morning')", "morning (used as 'Good morning')"},
		{"tuossa", "Adverb", "Right there (in sight)", "right there (in sight)"},
		{"teatteri", "noun", "Theater", "theater"},
		{"demokraatti", "Noun", "Democrat", "Democrat"},
	} {
		assert.Equal(t, tc.want, Normalize(tc.term, tc.pos, tc.in), "%s %q", tc.term, tc.in)
	}
}

// Every one of these is a name, a title or an acronym a reader of the audit kept capitalised.
func TestNormalizeKeepsNamesTitlesAndAcronyms(t *testing.T) {
	for _, tc := range []struct{ term, pos, in string }{
		{"keskiviikko", "Noun", "Wednesday"},
		{"heinäkuu", "Noun", "July"},
		{"toukokuu", "Noun", "May"},
		{"juhannus", "Noun", "Midsummer"},
		{"kiina", "Noun", "China"},
		{"venäläinen", "Adjective", "Russian"},
		{"hollantilainen", "Adjective", "Dutch (person/adjective)"},
		{"suomalaispuolustaja", "Noun", "Finnish defender"},
		{"puolustusministeriö", "Noun", "Ministry of Defense"},
		{"valtiosihteeri", "Noun", "State Secretary"},
		{"puolustusvoimat", "Noun", "Defence Forces"},
		{"kristillisdemokraatit", "Noun", "Christian Democrats"},
		{"vappu", "Noun", "May Day"},
		{"botox", "Noun", "Botox"},
		{"markdown", "Noun", "Markdown"},
		{"euroviisu", "Noun", "Eurovision"},
		{"tekoälysovellus", "Noun", "AI application"},
		{"tekoälypsykoosi", "Noun", "AI-psychosis"},
		{"katumaasturi", "Noun", "SUV (Sport Utility Vehicle)"},
		{"leppävaara", "Noun", "Leppävaara, a district of Espoo"},
		{"borrelialaji", "Noun", "Lyme disease species"},
		{"venetsia", "Proper Noun", "Venice"},
		{"viro", "Proper noun", "Estonia"},
		{"Helsinki", "Proper Noun", "Helsinki"},
		{"EU-laki", "Noun", "Dog"},
		{"sm-hopea", "Noun", "SM silver medal"},
		{"koira", "Noun", "dog"},
		{"", "Noun", "Dog"},
		{"koira", "Noun", ""},
	} {
		assert.Equal(t, tc.in, Normalize(tc.term, tc.pos, tc.in), "%s %q", tc.term, tc.in)
	}
}

func TestNormalizeLeavesAnUnknownOpeningWordAlone(t *testing.T) {
	assert.Equal(t, "Quuxer (Guest of sorrow)", Normalize("suruvieras", "Noun", "Quuxer (Guest of sorrow)"))
}

func TestAWordListCoversWhatTheWriteTimeListDoesNot(t *testing.T) {
	n := Normalizer{Extra: map[string]struct{}{"quuxer": {}}}
	assert.Equal(t, "quuxer (guest of sorrow)", n.Normalize("suruvieras", "Noun", "Quuxer (Guest of sorrow)"))
}

func TestNormalizeIsIdempotent(t *testing.T) {
	once := Normalize("kohteliaisuus", "Noun", "Politeness, courtesy")
	assert.Equal(t, once, Normalize("kohteliaisuus", "Noun", once))
}
