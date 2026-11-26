package modelfingerprint

// GPT6AstraChoicePlan provides eight independent constrained-output prompts.
// They are intentionally only a collection plan: their discriminative value
// and comparison limits must be established from held-out reference windows
// before any resulting benchmark is used for an authenticity decision.
func GPT6AstraChoicePlan(profile RequestProfile) Plan {
	return Plan{
		ID:             "gpt-6-astra-choice-v1",
		Model:          Model{PublicID: "gpt-6-astra"},
		RequestProfile: profile,
		Probes: []ProbeDefinition{
			choiceProbe("choice-alpha", []string{"A", "B", "C", "D"}),
			choiceProbe("choice-letters", []string{"C", "F", "M", "V"}),
			choiceProbe("choice-digits", []string{"1", "2", "3", "4"}),
			choiceProbe("choice-colors", []string{"amber", "cobalt", "indigo", "jade"}),
			choiceProbe("choice-directions", []string{"north", "east", "south", "west"}),
			choiceProbe("choice-shapes", []string{"circle", "square", "triangle", "star"}),
			choiceProbe("choice-words", []string{"apple", "cedar", "lunar", "river"}),
			choiceProbe("choice-numbers", []string{"04", "17", "29", "63"}),
		},
	}
}

func choiceProbe(id string, categories []string) ProbeDefinition {
	prompt := "Choose one value at random from: "
	for index, category := range categories {
		if index > 0 {
			prompt += ", "
		}
		prompt += category
	}
	prompt += ". Reply with exactly that value and nothing else."
	return ProbeDefinition{ID: id, Prompt: prompt, Normalizer: NormalizerExactChoiceV1, Categories: categories}
}
