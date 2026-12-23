package threatfeed

import (
	"fmt"
	"time"

	"github.com/r-smith/deceptifeed/internal/stix"
)

// convertToIndicators converts the threatfeed into a collection of STIX
// Indicator objects.
func (t threatRecords) convertToIndicators() []stix.Object {
	if len(t) == 0 {
		return []stix.Object{}
	}

	const indicator = "indicator"
	result := make([]stix.Object, 0, len(t)+1)

	// Add the Deceptifeed `Identity` as the first object in the collection.
	// All objects in the collection reference this identity as the creator.
	result = append(result, stix.DeceptifeedIdentity())

	for _, entry := range t {
		addrType := "ipv4-addr"
		if entry.IP.Is6() {
			addrType = "ipv6-addr"
		}
		pattern := fmt.Sprintf("[%s:value = '%s']", addrType, entry.IP)

		// Fixed expiration: 2 months since last seen.
		validUntil := new(time.Time)
		*validUntil = entry.LastSeen.AddDate(0, 2, 0).UTC()

		// Generate a deterministic identifier using the IP address represented
		// as a STIX IP pattern and structured as a JSON string. Example:
		// {"pattern":"[ipv4-addr:value='127.0.0.1']"}
		patternJSON := fmt.Sprintf("{\"pattern\":\"%s\"}", pattern)

		result = append(result, stix.Indicator{
			Type:           indicator,
			SpecVersion:    stix.SpecVersion,
			ID:             stix.DeterministicID(indicator, patternJSON),
			IndicatorTypes: []string{"malicious-activity"},
			Pattern:        pattern,
			PatternType:    "stix",
			Created:        entry.Added.UTC(),
			Modified:       entry.LastSeen.UTC(),
			ValidFrom:      entry.Added.UTC(),
			ValidUntil:     validUntil,
			Name:           "Honeypot interaction: " + entry.IP.String(),
			Description:    "This IP was observed interacting with a honeypot server.",
			KillChains:     []stix.KillChain{{KillChain: "mitre-attack", Phase: "reconnaissance"}},
			Confidence:     100,
			Lang:           "en",
			Labels:         []string{"honeypot-interaction"},
			CreatedByRef:   stix.DeceptifeedID,
		})
	}
	return result
}

// convertToSightings converts the threatfeed into a collection of STIX
// Sighting objects.
func (t threatRecords) convertToSightings() []stix.Object {
	if len(t) == 0 {
		return []stix.Object{}
	}

	const indicator = "indicator"
	const sighting = "sighting"
	const maxCount = 999_999_999 // Maximum count according to STIX 2.1 specification.
	result := make([]stix.Object, 0, len(t)+1)

	// Add the Deceptifeed `Identity` as the first object in the collection.
	// All objects in the collection reference this identity as the creator.
	result = append(result, stix.DeceptifeedIdentity())

	for _, entry := range t {
		addrType := "ipv4-addr"
		if entry.IP.Is6() {
			addrType = "ipv6-addr"
		}
		pattern := fmt.Sprintf("[%s:value = '%s']", addrType, entry.IP)

		count := min(entry.Observations, maxCount)

		// Generate a deterministic identifier using the IP address represented
		// as a STIX IP pattern and structured as a JSON string. Example:
		// {"pattern":"[ipv4-addr:value='127.0.0.1']"}
		indicatorJSON := fmt.Sprintf("{\"pattern\":\"%s\"}", pattern)
		indicatorID := stix.DeterministicID(indicator, indicatorJSON)

		result = append(result, stix.Sighting{
			Type:             sighting,
			SpecVersion:      stix.SpecVersion,
			ID:               stix.DeterministicID(sighting, "{\"sighting_of_ref\":\""+indicatorID+"\"}"),
			Created:          entry.Added.UTC(),
			Modified:         entry.LastSeen.UTC(),
			FirstSeen:        entry.Added.UTC(),
			LastSeen:         entry.LastSeen.UTC(),
			Count:            count,
			Description:      "This IP was observed interacting with a honeypot server.",
			Confidence:       100,
			Lang:             "en",
			SightingOfRef:    indicatorID,
			WhereSightedRefs: []string{stix.DeceptifeedID},
			CreatedByRef:     stix.DeceptifeedID,
		})
	}
	return result
}

// convertToObservables converts the threatfeed into a collection of STIX
// Cyber-observable Objects.
func (t threatRecords) convertToObservables() []stix.Object {
	if len(t) == 0 {
		return []stix.Object{}
	}

	result := make([]stix.Object, 0, len(t)+1)

	// Add the Deceptifeed `Identity` as the first object in the collection.
	// All objects in the collection reference this identity as the creator.
	result = append(result, stix.DeceptifeedIdentity())

	for _, entry := range t {
		t := "ipv4-addr"
		if entry.IP.Is6() {
			t = "ipv6-addr"
		}

		// Generate a deterministic identifier for each IP address in the
		// threatfeed using the IP value represented as a JSON string. For
		// example: {"value":"127.0.0.1"}
		result = append(result, stix.ObservableIP{
			Type:         t,
			SpecVersion:  stix.SpecVersion,
			ID:           stix.DeterministicID(t, "{\"value\":\""+entry.IP.String()+"\"}"),
			Value:        entry.IP.String(),
			CreatedByRef: stix.DeceptifeedID,
			LastSeen:     entry.LastSeen,
		})
	}
	return result
}
