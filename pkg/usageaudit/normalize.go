package usageaudit

import (
	"bytes"
	"encoding/json"
)

// Decode accepts only the usage object. Missing/null fields remain unavailable;
// numeric errors are recorded without exporting the original values or text.
func Decode(protocol string, raw json.RawMessage) Usage {
	u := Usage{}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&m) != nil || m == nil {
		return u
	}
	issue := func(code string) {
		for _, v := range u.Issues {
			if v == code {
				return
			}
		}
		u.Issues = append(u.Issues, code)
	}
	number := func(obj map[string]any, key string) *int64 {
		value, exists := obj[key]
		if !exists || value == nil {
			return nil
		}
		n, ok := value.(json.Number)
		if !ok {
			issue("invalid_counter")
			return nil
		}
		v, err := n.Int64()
		if err != nil || v > 1_000_000_000_000 || v < 0 {
			issue("invalid_counter")
			return nil
		}
		return &v
	}
	object := func(key string) map[string]any { v, _ := m[key].(map[string]any); return v }
	switch protocol {
	case "anthropic_messages", "anthropic":
		input := number(m, "input_tokens")
		u.Output = number(m, "output_tokens")
		u.CacheRead = number(m, "cache_read_input_tokens")
		u.CacheWrite = number(m, "cache_creation_input_tokens")
		u.CacheFields = u.CacheRead != nil && u.CacheWrite != nil
		if input != nil {
			total := *input
			if u.CacheRead != nil {
				total += *u.CacheRead
			}
			if u.CacheWrite != nil {
				total += *u.CacheWrite
			}
			u.Input = &total
		}
		creation := object("cache_creation")
		five, hour := number(creation, "ephemeral_5m_input_tokens"), number(creation, "ephemeral_1h_input_tokens")
		if u.CacheWrite != nil && five != nil && hour != nil && *u.CacheWrite != *five+*hour {
			issue("cache_write_breakdown_mismatch")
		}
	case "gemini":
		u.Input = number(m, "promptTokenCount")
		u.Output = number(m, "candidatesTokenCount")
		u.Reasoning = number(m, "thoughtsTokenCount")
		u.Total = number(m, "totalTokenCount")
		u.CacheRead = number(m, "cachedContentTokenCount")
		u.CacheFields = u.CacheRead != nil
		if u.Total != nil && u.Input != nil && u.Output != nil {
			minimum := *u.Input + *u.Output
			if u.Reasoning != nil {
				minimum += *u.Reasoning
			}
			if *u.Total < minimum {
				issue("total_smaller_than_components")
			}
		}
	default:
		inputKey, outputKey, detailsKey := "prompt_tokens", "completion_tokens", "prompt_tokens_details"
		outputDetails := "completion_tokens_details"
		if protocol == "openai_responses" {
			inputKey, outputKey, detailsKey, outputDetails = "input_tokens", "output_tokens", "input_tokens_details", "output_tokens_details"
		}
		u.Input = number(m, inputKey)
		u.Output = number(m, outputKey)
		u.Total = number(m, "total_tokens")
		details := object(detailsKey)
		u.CacheRead = number(details, "cached_tokens")
		u.CacheWrite = number(details, "cache_write_tokens")
		if u.CacheRead == nil {
			u.CacheRead = number(m, "prompt_cache_hit_tokens")
		}
		u.Reasoning = number(object(outputDetails), "reasoning_tokens")
		u.CacheFields = u.CacheRead != nil || u.CacheWrite != nil
		if u.Total != nil && u.Input != nil && u.Output != nil && *u.Total != *u.Input+*u.Output {
			issue("total_component_mismatch")
		}
		if u.Reasoning != nil && u.Output != nil && *u.Reasoning > *u.Output {
			issue("reasoning_exceeds_output")
		}
	}
	if protocol != "anthropic_messages" && protocol != "anthropic" && u.Input != nil {
		if u.CacheRead != nil && *u.CacheRead > *u.Input {
			issue("cache_exceeds_input")
		}
		if u.CacheWrite != nil && *u.CacheWrite > *u.Input {
			issue("cache_exceeds_input")
		}
		if u.CacheRead != nil && u.CacheWrite != nil && *u.CacheRead+*u.CacheWrite > *u.Input {
			issue("cache_exceeds_input")
		}
	}
	return u
}
