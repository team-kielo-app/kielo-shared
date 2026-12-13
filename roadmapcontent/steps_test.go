package roadmapcontent_test

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"

	"github.com/team-kielo-app/kielo-shared/openapi"
	"github.com/team-kielo-app/kielo-shared/roadmapcontent"
)

type holder struct {
	Content json.RawMessage `json:"content" kielo:"as=RoadmapLessonContentV3"`
}

func schemas(t *testing.T) map[string]map[string]any {
	t.Helper()
	r := openapi.NewRegistry("svc", "Svc", "test")
	r.Record("GET", "/api/v3/x", openapi.Route{Summary: "x", Tag: "x", Response: holder{}})
	raw, err := r.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Components.Schemas
}

func required(s map[string]any) []string {
	var out []string
	for _, v := range s["required"].([]any) {
		out = append(out, v.(string))
	}
	sort.Strings(out)
	return out
}

var wantRequired = map[string][]string{
	"info_card":               {"content_html"},
	"explanation":             {"content_html"},
	"listen_repeat":           {"phrase", "translation", "tts_language", "tts_text"},
	"quiz":                    {"correct_feedback", "incorrect_feedback", "options", "question"},
	"fill_blank":              {"correct_feedback", "incorrect_feedback", "options", "sentence_template", "translation_hint"},
	"sentence_builder":        {"correct_feedback", "incorrect_feedback", "prompt", "target_phrase", "translation", "tts_language", "tts_text", "word_tiles"},
	"true_false":              {"explanation", "is_true", "statement"},
	"match_pairs":             {"instruction", "pairs"},
	"listening_comprehension": {"learning_language_code", "options", "question", "tts_language", "tts_text"},
	"scenario_prompt":         {"options", "prompt", "scenario"},
	"categorization":          {"categories", "instruction", "items"},
	"spot_error":              {"context", "correct_feedback", "incorrect_feedback", "options", "sentence"},
	"branching_dialogue":      {"persona", "scenario", "turns"},
	"sentence_transformation": {"correct_feedback", "incorrect_feedback", "instruction", "options", "source_sentence"},
	"video":                   {"video_id"},
}

func TestLessonStepUnionCoversEveryStepTypeWithItsRequiredFields(t *testing.T) {
	s := schemas(t)
	union := s["LessonStepV3"]
	disc := union["discriminator"].(map[string]any)
	if disc["propertyName"] != "type" {
		t.Fatalf("discriminator = %v", disc)
	}
	mapping := disc["mapping"].(map[string]any)
	if len(mapping) != len(roadmapcontent.StepTypes) || len(union["oneOf"].([]any)) != len(roadmapcontent.StepTypes) {
		t.Fatalf("union has %d mapping entries, %d variants; want %d", len(mapping), len(union["oneOf"].([]any)), len(roadmapcontent.StepTypes))
	}
	for _, stepType := range roadmapcontent.StepTypes {
		ref, ok := mapping[stepType].(string)
		if !ok {
			t.Fatalf("no variant for %q", stepType)
		}
		variant := s[ref[len("#/components/schemas/"):]]
		want := append([]string{"id", "title", "type"}, wantRequired[stepType]...)
		sort.Strings(want)
		if got := required(variant); !reflect.DeepEqual(got, want) {
			t.Errorf("%s required = %v, want %v", stepType, got, want)
		}
		typeProp := variant["properties"].(map[string]any)["type"].(map[string]any)
		if enum := typeProp["enum"].([]any); len(enum) != 1 || enum[0] != stepType {
			t.Errorf("%s type enum = %v", stepType, enum)
		}
		if _, closed := variant["additionalProperties"]; closed {
			t.Errorf("%s closes additionalProperties; the producer pads empty arrays", stepType)
		}
	}
}

func TestLessonContentStepsAreTheUnion(t *testing.T) {
	s := schemas(t)
	content := s["RoadmapLessonContentV3"]
	steps := content["properties"].(map[string]any)["steps"].(map[string]any)
	if steps["items"].(map[string]any)["$ref"] != "#/components/schemas/LessonStepV3" {
		t.Fatalf("steps = %v", steps)
	}
	if got := required(content); !reflect.DeepEqual(got, []string{"practice_target_source", "practice_targets", "steps"}) {
		t.Fatalf("required = %v", got)
	}
}

func TestStepsContentRequiresOnlySteps(t *testing.T) {
	r := openapi.NewRegistry("svc", "Svc", "test")
	type draft struct {
		Content json.RawMessage `json:"content" kielo:"as=RoadmapLessonStepsContentV3"`
	}
	r.Record("GET", "/api/v3/x", openapi.Route{Summary: "x", Tag: "x", Response: draft{}})
	raw, err := r.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if got := required(doc.Components.Schemas["RoadmapLessonStepsContentV3"]); !reflect.DeepEqual(got, []string{"steps"}) {
		t.Fatalf("required = %v", got)
	}
}

func TestStepTypesMatchTheRegisteredUnion(t *testing.T) {
	if len(wantRequired) != len(roadmapcontent.StepTypes) {
		t.Fatalf("wantRequired has %d types, StepTypes %d", len(wantRequired), len(roadmapcontent.StepTypes))
	}
}

func TestPatchContentWritesFullStepsAndNeedsOnlySteps(t *testing.T) {
	r := openapi.NewRegistry("svc", "Svc", "test")
	type body struct {
		Editor json.RawMessage `json:"editor" kielo:"as=RoadmapLessonContentPatchV3"`
		Agent  json.RawMessage `json:"agent" kielo:"as=AgentRoadmapLessonContentPatchV3"`
	}
	r.Record("POST", "/api/v3/x", openapi.Route{Summary: "x", Tag: "x", RequestBody: body{}, Response: body{}})
	raw, err := r.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"RoadmapLessonContentPatchV3", "AgentRoadmapLessonContentPatchV3"} {
		s := doc.Components.Schemas[name]
		if got := required(s); !reflect.DeepEqual(got, []string{"steps"}) {
			t.Errorf("%s required = %v", name, got)
		}
		steps := s["properties"].(map[string]any)["steps"].(map[string]any)
		if steps["items"].(map[string]any)["$ref"] != "#/components/schemas/LessonStepV3" {
			t.Errorf("%s steps = %v", name, steps)
		}
	}
	if _, has := doc.Components.Schemas["AgentRoadmapLessonContentPatchV3"]["properties"].(map[string]any)["practice_targets"]; has {
		t.Error("an agent edit cannot carry practice_targets")
	}
}
