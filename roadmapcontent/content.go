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

// RoadmapLessonContentPatchV3 is lesson_content as a caller writes it: the lesson editor's
// create and update body (kielo-cms /roadmap/lessons, the engine's admin lessons). A write
// is partial at the lesson level (the update sends only the fields it changes), but a
// lesson_content that is sent replaces the stored one as a whole: steps is the complete
// new list, each step a full LessonStepV3, and there is no per-step patch by id. The editor
// derives practice targets from the steps on save, so the keys after steps are optional
// and a stored lesson's own are the ones that count.
type RoadmapLessonContentPatchV3 struct {
	Steps                []LessonStepV3            `json:"steps"`
	PracticeTargets      []RoadmapPracticeTargetV3 `json:"practice_targets,omitempty"`
	PracticeTargetSource string                    `json:"practice_target_source,omitempty" enum:"explicit,fallback,unavailable"`
	Shape                string                    `json:"shape,omitempty" enum:"mixed,discovery,drill,scenario"`
	Kind                 string                    `json:"kind,omitempty" enum:"lesson,video,scene,reading,text"`
	LearningLanguageCode string                    `json:"learning_language_code,omitempty"`
	PracticeWords        []string                  `json:"practice_words,omitempty"`
	GrammarConcepts      []string                  `json:"grammar_concepts,omitempty"`
}

// AgentRoadmapLessonContentPatchV3 is lesson_content of an agent change-set edit
// (roadmap.lesson_insert, roadmap.lesson_patch). Like the editor's write it replaces the
// stored content as a whole: steps is the complete new list (1 to 100 full steps). Practice
// targets belong to the lesson editor: a set that carries them is refused, and a patch
// keeps the stored lesson's own.
type AgentRoadmapLessonContentPatchV3 struct {
	Steps                []LessonStepV3 `json:"steps"`
	Shape                string         `json:"shape,omitempty" enum:"mixed,discovery,drill,scenario"`
	Kind                 string         `json:"kind,omitempty" enum:"lesson,video,scene,reading,text"`
	LearningLanguageCode string         `json:"learning_language_code,omitempty"`
	PracticeWords        []string       `json:"practice_words,omitempty"`
	GrammarConcepts      []string       `json:"grammar_concepts,omitempty"`
}
