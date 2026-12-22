package roadmapcontent

import "github.com/team-kielo-app/kielo-shared/openapi"

type LessonStepV3 interface {
	lessonStepV3()
}

var StepTypes = []string{
	"info_card", "explanation", "listen_repeat", "quiz", "fill_blank", "sentence_builder", "true_false",
	"match_pairs", "listening_comprehension", "scenario_prompt", "categorization", "spot_error",
	"branching_dialogue", "sentence_transformation", "video",
}

var _ = registerLessonStepUnion()

func registerLessonStepUnion() bool {
	openapi.RegisterUnion[LessonStepV3]("type",
		openapi.Variant("info_card", InfoCardStepV3{}),
		openapi.Variant("explanation", ExplanationStepV3{}),
		openapi.Variant("listen_repeat", ListenRepeatStepV3{}),
		openapi.Variant("quiz", QuizStepV3{}),
		openapi.Variant("fill_blank", FillBlankStepV3{}),
		openapi.Variant("sentence_builder", SentenceBuilderStepV3{}),
		openapi.Variant("true_false", TrueFalseStepV3{}),
		openapi.Variant("match_pairs", MatchPairsStepV3{}),
		openapi.Variant("listening_comprehension", ListeningComprehensionStepV3{}),
		openapi.Variant("scenario_prompt", ScenarioPromptStepV3{}),
		openapi.Variant("categorization", CategorizationStepV3{}),
		openapi.Variant("spot_error", SpotErrorStepV3{}),
		openapi.Variant("branching_dialogue", BranchingDialogueStepV3{}),
		openapi.Variant("sentence_transformation", SentenceTransformationStepV3{}),
		openapi.Variant("video", VideoStepV3{}),
	)
	openapi.RegisterSchemaType(RoadmapLessonContentV3{})
	openapi.RegisterSchemaType(RoadmapLessonStepsContentV3{})
	return true
}

// LessonStepBaseV3 is what every step carries. title is in the support language;
// learning_language_code and tts_language are absent on many non-audio steps,
// where the lesson-level code applies. Variants that need tts_language or
// learning_language_code declare their own required copy.
type LessonStepBaseV3 struct {
	ID                   string `json:"id"`
	Title                string `json:"title"`
	Emoji                string `json:"emoji,omitempty"`
	LearningLanguageCode string `json:"learning_language_code,omitempty"`
	TTSLanguage          string `json:"tts_language,omitempty"`
}

// LessonOptionV3 is one answer. feedback is the support language. text is in the learning language on fill_blank,
// scenario_prompt, branching scenes and sentence_transformation, and in the support language on spot_error. On quiz
// and listening_comprehension it is either, so lang says which: "target" is learning-language text the lesson
// localizer never translates, "support" is text it translates. An option without lang is read by language detection.
type LessonOptionV3 struct {
	Text      string `json:"text"`
	IsCorrect bool   `json:"is_correct"`
	Feedback  string `json:"feedback,omitempty"`
	Lang      string `json:"lang,omitempty" enum:"target,support"`
}

// LessonDialogueTurnV3 is one glossed line of an explanation scene: phrase in
// the learning language, translation its support-language gloss.
type LessonDialogueTurnV3 struct {
	TurnID      string `json:"turn_id"`
	Speaker     string `json:"speaker"`
	Phrase      string `json:"phrase"`
	Translation string `json:"translation"`
}

// LessonListeningTurnV3 is one speaker's line in a listening step. The phrases in order are the words of the step's
// tts_text; speaker and gender say whose voice each line is.
type LessonListeningTurnV3 struct {
	TurnID  string `json:"turn_id"`
	Speaker string `json:"speaker"`
	Gender  string `json:"gender,omitempty" enum:"female,male"`
	Phrase  string `json:"phrase"`
}

// LessonBranchingTurnV3 is one line of a branching scene with the replies the
// learner can pick.
type LessonBranchingTurnV3 struct {
	TurnID      string           `json:"turn_id"`
	Speaker     string           `json:"speaker"`
	Phrase      string           `json:"phrase"`
	Translation string           `json:"translation"`
	Options     []LessonOptionV3 `json:"options"`
}

type LessonPersonaV3 struct {
	Name    string `json:"name"`
	Age     *int   `json:"age,omitempty"`
	Context string `json:"context,omitempty"`
}

type LessonSceneLineV3 struct {
	Text        string `json:"text"`
	Translation string `json:"translation"`
}

// LessonSceneV3 is the small illustrated scene a listen_repeat step can carry.
type LessonSceneV3 struct {
	Place        string            `json:"place"`
	Who          string            `json:"who"`
	Task         string            `json:"task"`
	Illustration string            `json:"illustration" enum:"work,home,school,health,cafe,travel,shop,greeting,reading"`
	Opener       LessonSceneLineV3 `json:"opener"`
	Reply        LessonSceneLineV3 `json:"reply"`
}

type LessonMatchPairV3 struct {
	Left  string `json:"left"`
	Right string `json:"right"`
}

// LessonCategoryV3 label is in either language; lang says which, as on LessonOptionV3.
type LessonCategoryV3 struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Lang  string `json:"lang,omitempty" enum:"target,support"`
}

type LessonCategoryItemV3 struct {
	Text       string `json:"text"`
	CategoryID string `json:"category_id"`
}

type InfoCardStepV3 struct {
	LessonStepBaseV3
	Type        string `json:"type" enum:"info_card"`
	ContentHTML string `json:"content_html"`
	TTSText     string `json:"tts_text,omitempty"`
}

// ExplanationStepV3 turns are the glossed lines of a scene. tts_text is the audio
// script and is not a substitute for turns; the engine's unglossed-scene
// invariant, not this schema, decides when a scene needs them.
type ExplanationStepV3 struct {
	LessonStepBaseV3
	Type        string                 `json:"type" enum:"explanation"`
	ContentHTML string                 `json:"content_html"`
	TTSText     string                 `json:"tts_text,omitempty"`
	Turns       []LessonDialogueTurnV3 `json:"turns,omitempty"`
}

type ListenRepeatStepV3 struct {
	LessonStepBaseV3
	Type        string         `json:"type" enum:"listen_repeat"`
	Phrase      string         `json:"phrase"`
	Translation string         `json:"translation"`
	Phonetic    string         `json:"phonetic,omitempty"`
	TTSText     string         `json:"tts_text"`
	TTSLanguage string         `json:"tts_language"`
	Scene       *LessonSceneV3 `json:"scene,omitempty"`
}

type QuizStepV3 struct {
	LessonStepBaseV3
	Type              string           `json:"type" enum:"quiz"`
	Question          string           `json:"question"`
	Options           []LessonOptionV3 `json:"options"`
	CorrectFeedback   string           `json:"correct_feedback"`
	IncorrectFeedback string           `json:"incorrect_feedback"`
}

type FillBlankStepV3 struct {
	LessonStepBaseV3
	Type              string           `json:"type" enum:"fill_blank"`
	SentenceTemplate  string           `json:"sentence_template"`
	TranslationHint   string           `json:"translation_hint"`
	Options           []LessonOptionV3 `json:"options"`
	CorrectFeedback   string           `json:"correct_feedback"`
	IncorrectFeedback string           `json:"incorrect_feedback"`
}

type SentenceBuilderStepV3 struct {
	LessonStepBaseV3
	Type              string   `json:"type" enum:"sentence_builder"`
	Prompt            string   `json:"prompt"`
	Translation       string   `json:"translation"`
	TranslationHint   string   `json:"translation_hint,omitempty"`
	TargetPhrase      string   `json:"target_phrase"`
	WordTiles         []string `json:"word_tiles"`
	AcceptedAnswers   []string `json:"accepted_answers,omitempty"`
	TTSText           string   `json:"tts_text"`
	TTSLanguage       string   `json:"tts_language"`
	CorrectFeedback   string   `json:"correct_feedback"`
	IncorrectFeedback string   `json:"incorrect_feedback"`
}

// TrueFalseStepV3 statement is a sentence about the language or a sentence in it to judge against a text;
// statement_lang says which, as lang does on LessonOptionV3.
type TrueFalseStepV3 struct {
	LessonStepBaseV3
	Type          string `json:"type" enum:"true_false"`
	Statement     string `json:"statement"`
	StatementLang string `json:"statement_lang,omitempty" enum:"target,support"`
	IsTrue        bool   `json:"is_true"`
	Explanation   string `json:"explanation"`
}

type MatchPairsStepV3 struct {
	LessonStepBaseV3
	Type        string              `json:"type" enum:"match_pairs"`
	Instruction string              `json:"instruction"`
	Pairs       []LessonMatchPairV3 `json:"pairs"`
}

type ListeningComprehensionStepV3 struct {
	LessonStepBaseV3
	Type                  string                  `json:"type" enum:"listening_comprehension"`
	Question              string                  `json:"question"`
	Options               []LessonOptionV3        `json:"options"`
	TTSText               string                  `json:"tts_text"`
	TTSLanguage           string                  `json:"tts_language"`
	LearningLanguageCode  string                  `json:"learning_language_code"`
	ShowText              *bool                   `json:"show_text,omitempty"`
	RevealTextAfterAnswer *bool                   `json:"reveal_text_after_answer,omitempty"`
	Turns                 []LessonListeningTurnV3 `json:"turns,omitempty"`
	CorrectFeedback       string                  `json:"correct_feedback,omitempty"`
	IncorrectFeedback     string                  `json:"incorrect_feedback,omitempty"`
}

type ScenarioPromptStepV3 struct {
	LessonStepBaseV3
	Type              string           `json:"type" enum:"scenario_prompt"`
	Prompt            string           `json:"prompt"`
	Scenario          string           `json:"scenario"`
	Persona           *LessonPersonaV3 `json:"persona,omitempty"`
	Options           []LessonOptionV3 `json:"options"`
	CorrectFeedback   string           `json:"correct_feedback,omitempty"`
	IncorrectFeedback string           `json:"incorrect_feedback,omitempty"`
}

type CategorizationStepV3 struct {
	LessonStepBaseV3
	Type        string                 `json:"type" enum:"categorization"`
	Instruction string                 `json:"instruction"`
	Categories  []LessonCategoryV3     `json:"categories"`
	Items       []LessonCategoryItemV3 `json:"items"`
}

type SpotErrorStepV3 struct {
	LessonStepBaseV3
	Type              string           `json:"type" enum:"spot_error"`
	Context           string           `json:"context"`
	Sentence          string           `json:"sentence"`
	Options           []LessonOptionV3 `json:"options"`
	CorrectFeedback   string           `json:"correct_feedback"`
	IncorrectFeedback string           `json:"incorrect_feedback"`
}

type BranchingDialogueStepV3 struct {
	LessonStepBaseV3
	Type     string                  `json:"type" enum:"branching_dialogue"`
	Persona  LessonPersonaV3         `json:"persona"`
	Scenario string                  `json:"scenario"`
	Turns    []LessonBranchingTurnV3 `json:"turns"`
}

type SentenceTransformationStepV3 struct {
	LessonStepBaseV3
	Type              string           `json:"type" enum:"sentence_transformation"`
	Instruction       string           `json:"instruction"`
	SourceSentence    string           `json:"source_sentence"`
	Options           []LessonOptionV3 `json:"options"`
	CorrectFeedback   string           `json:"correct_feedback"`
	IncorrectFeedback string           `json:"incorrect_feedback"`
}

// VideoStepV3 may also carry video_id_non_en, the video a non-English support language plays. It stays
// out of the schema: a language-suffixed property is what _lint-oas-language-suffixed-props rejects.
type VideoStepV3 struct {
	LessonStepBaseV3
	Type    string `json:"type" enum:"video"`
	VideoID string `json:"video_id"`
}

func (InfoCardStepV3) lessonStepV3()               {}
func (ExplanationStepV3) lessonStepV3()            {}
func (ListenRepeatStepV3) lessonStepV3()           {}
func (QuizStepV3) lessonStepV3()                   {}
func (FillBlankStepV3) lessonStepV3()              {}
func (SentenceBuilderStepV3) lessonStepV3()        {}
func (TrueFalseStepV3) lessonStepV3()              {}
func (MatchPairsStepV3) lessonStepV3()             {}
func (ListeningComprehensionStepV3) lessonStepV3() {}
func (ScenarioPromptStepV3) lessonStepV3()         {}
func (CategorizationStepV3) lessonStepV3()         {}
func (SpotErrorStepV3) lessonStepV3()              {}
func (BranchingDialogueStepV3) lessonStepV3()      {}
func (SentenceTransformationStepV3) lessonStepV3() {}
func (VideoStepV3) lessonStepV3()                  {}
