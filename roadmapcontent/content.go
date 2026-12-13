package roadmapcontent

// RoadmapPracticeTargetV3 is one word or grammar concept a lesson practices.
// support_language_code is an empty string in stored data.
type RoadmapPracticeTargetV3 struct {
	ItemID               string `json:"item_id"`
	ItemType             string `json:"item_type" enum:"BaseWord,GrammarConcept"`
	DisplayText          string `json:"display_text"`
	SupportText          string `json:"support_text"`
	LearningLanguageCode string `json:"learning_language_code"`
	SupportLanguageCode  string `json:"support_language_code"`
}

// RoadmapLessonContentV3 is lesson_content of a roadmap lesson: steps plus the
// practice targets. A path item (scene, reading or text) points at a Juka scene, a reader series or a
// text and carries steps: [] by design.
type RoadmapLessonContentV3 struct {
	Steps                []LessonStepV3            `json:"steps"`
	PracticeTargets      []RoadmapPracticeTargetV3 `json:"practice_targets"`
	PracticeTargetSource string                    `json:"practice_target_source" enum:"explicit,fallback,unavailable"`
	PracticeTargetsBasis string                    `json:"practice_targets_basis,omitempty"`
	Shape                string                    `json:"shape,omitempty" enum:"mixed,discovery,drill,scenario"`
	Kind                 string                    `json:"kind,omitempty" enum:"lesson,video,scene,reading,text"`
	LearningLanguageCode string                    `json:"learning_language_code,omitempty"`
	PracticeWords        []string                  `json:"practice_words,omitempty"`
	GrammarConcepts      []string                  `json:"grammar_concepts,omitempty"`
}

// RoadmapLessonStepsContentV3 is lesson_content before the engine completes it on
// read: a drafted lesson (not saved yet) or a stored row an agent reads. The steps
// are always there; practice targets and the rest are present when the lesson has
// them (a new video, reading or scene lesson has only kind and steps).
type RoadmapLessonStepsContentV3 struct {
	Steps                []LessonStepV3            `json:"steps"`
	PracticeTargets      []RoadmapPracticeTargetV3 `json:"practice_targets,omitempty"`
	PracticeTargetSource string                    `json:"practice_target_source,omitempty" enum:"explicit,fallback,unavailable"`
	PracticeTargetsBasis string                    `json:"practice_targets_basis,omitempty"`
	Shape                string                    `json:"shape,omitempty" enum:"mixed,discovery,drill,scenario"`
	Kind                 string                    `json:"kind,omitempty" enum:"lesson,video,scene,reading,text"`
	LearningLanguageCode string                    `json:"learning_language_code,omitempty"`
	PracticeWords        []string                  `json:"practice_words,omitempty"`
	GrammarConcepts      []string                  `json:"grammar_concepts,omitempty"`
}
